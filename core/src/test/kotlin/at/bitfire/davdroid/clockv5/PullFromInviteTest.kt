/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import android.util.Base64
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.After
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * End-to-end tests for [CalendarImport.pullFromInvite] (§8.6 unlock-and-pull
 * flow): a real [V5Client] against the mocked HTTP layer ([V5HttpFake]),
 * covering /config, the invite-vs-config epoch check, the manifest and row
 * fetches, and the §5 error mapping as it surfaces through the flow.
 */
@RunWith(RobolectricTestRunner::class)
class PullFromInviteTest {

    private val http = V5HttpFake()

    private val homeTz = ZoneId.of("Europe/Vienna")
    private val baseUrl = "https://clock.example/".toHttpUrl()

    private val aes1 = ByteArray(V5Crypto.MASTER_KEY_LEN) { (it + 5).toByte() }
    private val keys = V5Crypto.V5Keys(aes1)

    /** ≥ 40 character password per §2/§8.6. */
    private val password = "0123456789".repeat(5)

    @After
    fun tearDown() {
        http.unmock()
    }


    // fixtures

    private fun ok(body: String) = V5HttpFake.Result(200, body)

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

    private fun bucketId(day: LocalDate) = "cal:" + day.format(DateTimeFormatter.ofPattern("yyyyMMdd"))

    private fun passwordlessInvite(ep: Long = 7) =
        """{"v":1,"ep":$ep,"auth_ui":"${keys.authUiHex}","aes1":"${b64(aes1)}"}"""

    /** Password-protected invite (argon2id 256 KiB/t2/p1, cheap test parameters). */
    private fun passwordInvite(ep: Long = 7): String {
        val salt = ByteArray(V5Crypto.KDF_SALT_LEN) { (it + 1).toByte() }
        val kek = V5Crypto.argon2id(password.toCharArray(), salt, 256, 2, 1)
        val wrapNonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 0x40).toByte() }
        val wrapped = wrapNonce + aesGcmEncrypt(kek, wrapNonce, "boot".toByteArray(Charsets.US_ASCII), aes1)
        return """{"v":1,"ep":$ep,"auth_ui":"${keys.authUiHex}","kdf":"argon2id",""" +
            """"kdf_params":{"m_kib":256,"t":2,"p":1},"salt":"${salt.hex()}","wrapped":"${b64(wrapped)}"}"""
    }

    /** §8.2 /config body; the client only parses it (AES1 comes from the invite). */
    private fun configJson(ep: Long = 7) =
        """{"kdf":"argon2id","kdf_params":{"m_kib":256,"t":2,"p":1},"salt":"${"ab".repeat(16)}",""" +
            """"wrapped":"${b64(ByteArray(V5Crypto.WRAPPED_LEN))}","ep":$ep,"ver":3}"""

    private fun manifestJson(vararg ids: String) =
        """{"rows":[${ids.joinToString(",") { """{"id":"$it","ver":1,"ep":7}""" }}]}"""

    private fun eventJson(id: String, date: LocalDate, hh: Int, mm: Int, title: String) =
        """{"id":"$id","date":"$date","hh":$hh,"mm":$mm,"title":"$title"}"""

    private fun payload(vararg events: String) = """{"events":[${events.joinToString(",")}]}"""

    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, pt: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(V5Crypto.TAG_LEN * 8, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(pt)
    }

    /** Encrypts [events] exactly like a writer would (§6): K_data, rowAad(id, ver, ep). */
    private fun rowJson(id: String, events: String): String {
        val nonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 3).toByte() }
        val ct = aesGcmEncrypt(keys.kData, nonce, V5Crypto.rowAad(id, 1, 7), events.toByteArray(Charsets.UTF_8))
        return """{"ver":1,"ep":7,"nonce":"${b64(nonce)}","ct":"${b64(ct)}"}"""
    }


    // the flow

    @Test
    fun `pulls and decrypts the calendar window through the full HTTP flow`() {
        val day1 = LocalDate.now(homeTz).plusDays(1)
        val day2 = LocalDate.now(homeTz).plusDays(2)
        val id1 = bucketId(day1)
        val id2 = bucketId(day2)
        http.route { path ->
            when (path) {
                "/config" -> ok(configJson())
                "/rows" -> ok(manifestJson(id1, id2))
                "/rows/$id1" -> ok(rowJson(id1, payload(eventJson("d:11111111-1111-1111-1111-111111111111", day1, 8, 30, "first"))))
                "/rows/$id2" -> ok(rowJson(id2, payload(eventJson("t:22222222-2222-2222-2222-222222222222", day2, 9, 15, "second"))))
                else -> V5HttpFake.Result(500, "{}")
            }
        }

        val result = CalendarImport().pullFromInvite(passwordlessInvite(), null, baseUrl, homeTz)

        result.buckets shouldBe 2
        result.events.map { it.id } shouldBe listOf("d:11111111-1111-1111-1111-111111111111", "t:22222222-2222-2222-2222-222222222222")
        result.events[0].date shouldBe day1
        result.events[0].hh shouldBe 8
        result.events[0].mm shouldBe 30
        result.events[0].title shouldBe "first"
        result.warnings shouldBe emptyList()

        // §4: every request carries the derived AUTH_UI as Bearer; config is fetched first
        http.requests.first().first shouldBe "/config"
        http.requests.map { it.second }.toSet() shouldBe setOf("Bearer ${keys.authUiHex}")
        http.requests.count { it.first.startsWith("/rows/") } shouldBe 2
    }

    @Test
    fun `supports the password-protected invite variant end to end`() {
        val day = LocalDate.now(homeTz).plusDays(3)
        val id = bucketId(day)
        http.route { path ->
            when (path) {
                "/config" -> ok(configJson())
                "/rows" -> ok(manifestJson(id))
                "/rows/$id" -> ok(rowJson(id, payload(eventJson("d:33333333-3333-3333-3333-333333333333", day, 12, 0, "with password"))))
                else -> V5HttpFake.Result(500, "{}")
            }
        }

        val result = CalendarImport().pullFromInvite(passwordInvite(), password, baseUrl, homeTz)

        result.buckets shouldBe 1
        result.events.map { it.id } shouldBe listOf("d:33333333-3333-3333-3333-333333333333")
        result.warnings shouldBe emptyList()
    }

    @Test
    fun `an empty 404 on the config endpoint is the unauthenticated silent drop`() {
        // §4/§5: the bearer gate fails with an EMPTY 404; surfaced as UNAUTHENTICATED
        // (retryable), distinct from a missing resource
        http.route { V5HttpFake.Result(404, "") }

        val e = shouldThrow<V5Client.V5ApiException> {
            CalendarImport().pullFromInvite(passwordlessInvite(), null, baseUrl, homeTz)
        }

        e.kind shouldBe V5Client.ErrorKind.UNAUTHENTICATED
        e.httpCode shouldBe 404
    }

    @Test
    fun `a config epoch above the invite epoch means the invite is stale`() {
        // §8.6: ep mismatch = invite stale, re-issue; must not silently import
        val day = LocalDate.now(homeTz).plusDays(1)
        val id = bucketId(day)
        http.route { path ->
            when (path) {
                "/config" -> ok(configJson(ep = 9))       // invite was issued at ep 7
                "/rows" -> ok(manifestJson(id))
                "/rows/$id" -> ok(rowJson(id, payload()))
                else -> V5HttpFake.Result(500, "{}")
            }
        }

        val e = shouldThrow<V5CryptoException> {
            CalendarImport().pullFromInvite(passwordlessInvite(ep = 7), null, baseUrl, homeTz)
        }

        (e.message ?: "") shouldContain "stale"
    }

    @Test
    fun `a 429 on the config endpoint surfaces as RATE_LIMITED with the Retry-After hint`() {
        http.route { V5HttpFake.Result(429, """{"error":"rate"}""", mapOf("Retry-After" to "30")) }

        val e = shouldThrow<V5Client.V5ApiException> {
            CalendarImport().pullFromInvite(passwordlessInvite(), null, baseUrl, homeTz)
        }

        e.kind shouldBe V5Client.ErrorKind.RATE_LIMITED
        (e.message ?: "") shouldContain "Retry-After 30"
    }

    @Test
    fun `a row gone with an authenticated not_found body is a warning, not a failure`() {
        // §5: 404 WITH body = row deleted between manifest and fetch → skip + warn
        val day1 = LocalDate.now(homeTz).plusDays(1)
        val day2 = LocalDate.now(homeTz).plusDays(2)
        val id1 = bucketId(day1)
        val id2 = bucketId(day2)
        http.route { path ->
            when (path) {
                "/config" -> ok(configJson())
                "/rows" -> ok(manifestJson(id1, id2))
                "/rows/$id1" -> V5HttpFake.Result(404, """{"error":"not_found"}""")
                "/rows/$id2" -> ok(rowJson(id2, payload(eventJson("d:44444444-4444-4444-4444-444444444444", day2, 10, 0, "kept"))))
                else -> V5HttpFake.Result(500, "{}")
            }
        }

        val result = CalendarImport().pullFromInvite(passwordlessInvite(), null, baseUrl, homeTz)

        result.buckets shouldBe 1
        result.events.map { it.id } shouldBe listOf("d:44444444-4444-4444-4444-444444444444")
        result.warnings.size shouldBe 1
        result.warnings[0] shouldContain "not_found"
    }

    @Test
    fun `an empty 404 on a row is an auth failure, not a missing row`() {
        // §5: the same 404 WITHOUT body is the silent drop — a client conflating
        // the two would mis-report live rows as "offline"
        val id = bucketId(LocalDate.now(homeTz).plusDays(1))
        http.route { path ->
            when (path) {
                "/config" -> ok(configJson())
                "/rows" -> ok(manifestJson(id))
                "/rows/$id" -> V5HttpFake.Result(404, "")
                else -> V5HttpFake.Result(500, "{}")
            }
        }

        val e = shouldThrow<V5Client.V5ApiException> {
            CalendarImport().pullFromInvite(passwordlessInvite(), null, baseUrl, homeTz)
        }

        e.kind shouldBe V5Client.ErrorKind.UNAUTHENTICATED
    }

}
