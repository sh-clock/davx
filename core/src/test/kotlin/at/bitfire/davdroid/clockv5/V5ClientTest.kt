/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import android.util.Base64
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.After
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Unit tests for [V5Client] against a mocked HTTP layer ([V5HttpFake]):
 *  - §5 error mapping, in particular the empty-404 silent drop vs the
 *    authenticated 404 with "not_found" body,
 *  - §4 Bearer authentication header,
 *  - §8.2/§9 response parsing incl. §9a R4 shape validation: type-confused
 *    fields must surface as [V5CryptoException], never as a runtime cast error.
 */
@RunWith(RobolectricTestRunner::class)
class V5ClientTest {

    private val http = V5HttpFake()

    private val bearerHex = "ab".repeat(32)      // any 64 hex chars
    private val baseUrl = "https://clock.example/".toHttpUrl()

    @After
    fun tearDown() {
        http.unmock()
    }


    // helpers

    private fun ok(body: String) = V5HttpFake.Result(200, body)

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun client() = V5Client(baseUrl, bearerHex)

    /** /config body with raw JSON fragments so malformed variants are easy to build. */
    private fun configJson(
        kdf: String = """"argon2id"""",
        kdfParams: String = """{"m_kib":256,"t":2,"p":1}""",
        salt: String = """"${"ab".repeat(16)}"""",
        wrapped: String = """"${b64(ByteArray(V5Crypto.WRAPPED_LEN))}"""",
        ep: String = "7",
        ver: String = "3"
    ) = """{"kdf":$kdf,"kdf_params":$kdfParams,"salt":$salt,"wrapped":$wrapped,"ep":$ep,"ver":$ver}"""

    /** §6 row envelope body with raw JSON fragments. */
    private fun rowJson(
        ver: String = "1",
        ep: String = "7",
        nonce: String = """"${b64(ByteArray(V5Crypto.NONCE_LEN))}"""",
        ct: String = """"${b64(ByteArray(48))}""""
    ) = """{"ver":$ver,"ep":$ep,"nonce":$nonce,"ct":$ct}"""


    // §4 Bearer authentication

    @Test
    fun `sends the AUTH_UI as Bearer token on every request`() {
        http.route {
            when (it) {
                "/config" -> ok(configJson())
                "/rows" -> ok("""{"rows":[{"id":"cal:20260101","ver":1,"ep":7}]}""")
                else -> ok(rowJson())
            }
        }
        val client = client()
        client.getConfig()
        client.getManifest()
        client.getRow("cal:20260101")

        http.requests.map { it.first } shouldBe listOf("/config", "/rows", "/rows/cal:20260101")
        http.requests.map { it.second }.toSet() shouldBe setOf("Bearer $bearerHex")
    }


    // §8.2 GET /config parsing

    @Test
    fun `getConfig parses a valid argon2id config`() {
        val wrapped = ByteArray(V5Crypto.WRAPPED_LEN) { (it + 1).toByte() }
        http.route { ok(configJson(wrapped = """"${b64(wrapped)}"""")) }

        val config = client().getConfig()

        config.kdf shouldBe "argon2id"
        config.kdfParams shouldBe V5Crypto.KdfParams.Argon2id(256, 2, 1)
        config.salt.contentEquals(V5Crypto.parseHexOrThrow("ab".repeat(16), "test")) shouldBe true
        config.wrapped.contentEquals(wrapped) shouldBe true
        config.ep shouldBe 7
        config.ver shouldBe 3
    }

    @Test
    fun `getConfig parses a valid pbkdf2 config`() {
        http.route { ok(configJson(kdf = """"pbkdf2"""", kdfParams = """{"iters":${V5Crypto.PBKDF2_MIN_ITERS}}""")) }

        val config = client().getConfig()

        config.kdf shouldBe "pbkdf2"
        config.kdfParams shouldBe V5Crypto.KdfParams.Pbkdf2(V5Crypto.PBKDF2_MIN_ITERS)
    }

    @Test
    fun `getConfig rejects type-confused and malformed fields (9a R4)`() {
        val variants = mapOf(
            "kdf as object" to configJson(kdf = "{}"),
            "kdf as array" to configJson(kdf = "[]"),
            "kdf as number" to configJson(kdf = "60"),
            "kdf as null" to configJson(kdf = "null"),
            "kdf_params as string" to configJson(kdfParams = """"argon2id""""),
            "kdf_params as array" to configJson(kdfParams = "[]"),
            "kdf_params as null" to configJson(kdfParams = "null"),
            "m_kib as object" to configJson(kdfParams = """{"m_kib":{},"t":2,"p":1}"""),
            "m_kib as array" to configJson(kdfParams = """{"m_kib":[256],"t":2,"p":1}"""),
            "m_kib as null" to configJson(kdfParams = """{"m_kib":null,"t":2,"p":1}"""),
            "t as object" to configJson(kdfParams = """{"m_kib":256,"t":{},"p":1}"""),
            "p as array" to configJson(kdfParams = """{"m_kib":256,"t":2,"p":[]}"""),
            "salt as object" to configJson(salt = "{}"),
            "salt as array" to configJson(salt = "[]"),
            "salt as number" to configJson(salt = "60"),
            "wrapped as object" to configJson(wrapped = "{}"),
            "wrapped as non-base64" to configJson(wrapped = "\"!!! not base64 !!!\""),
            "wrapped as number" to configJson(wrapped = "60"),
            "ep as object" to configJson(ep = "{}"),
            "ep as float" to configJson(ep = "1.5"),
            "ep as string" to configJson(ep = "\"7\""),
            "ep as null" to configJson(ep = "null"),
            "ep as zero" to configJson(ep = "0"),
            "ver as object" to configJson(ver = "{}"),
            "ver as string" to configJson(ver = "\"3\"")
        )
        variants.forEach { (what, json) ->
            http.route { ok(json) }
            try {
                client().getConfig()
                throw AssertionError("config with $what must be rejected")
            } catch (e: V5CryptoException) {
                // expected: contained, never a ClassCastException/IllegalStateException
            }
        }
    }

    @Test
    fun `getConfig rejects invalid JSON and non-object bodies`() {
        for (body in listOf("{", "]", "[1,2,3]", "\"config\"", "42")) {
            http.route { ok(body) }
            try {
                client().getConfig()
                throw AssertionError("config body <$body> must be rejected")
            } catch (e: V5CryptoException) {
                // expected
            }
        }
    }


    // §5 error mapping

    @Test
    fun `an empty 404 is the unauthenticated silent drop, a 404 with body is NOT_FOUND`() {
        // §4 silent drop: empty body; callers may retry (e.g. gate misfire), but must not
        // confuse it with a missing resource
        http.route { V5HttpFake.Result(404, "") }
        val silent = shouldThrow<V5Client.V5ApiException> { client().getConfig() }
        silent.kind shouldBe V5Client.ErrorKind.UNAUTHENTICATED
        silent.httpCode shouldBe 404

        // authenticated 404 with JSON body: a real "resource missing"
        http.route { V5HttpFake.Result(404, """{"error":"not_found"}""") }
        val missing = shouldThrow<V5Client.V5ApiException> { client().getConfig() }
        missing.kind shouldBe V5Client.ErrorKind.NOT_FOUND
        missing.httpCode shouldBe 404
    }

    @Test
    fun `maps the remaining §5 status and error bodies`() {
        val cases = listOf(
            Triple(400, """{"error":"stale_epoch"}""", V5Client.ErrorKind.STALE_EPOCH),
            Triple(400, """{"error":"bad"}""", V5Client.ErrorKind.BAD_REQUEST),
            Triple(400, "", V5Client.ErrorKind.BAD_REQUEST),
            Triple(403, "", V5Client.ErrorKind.FORBIDDEN),
            Triple(429, """{"error":"rate"}""", V5Client.ErrorKind.RATE_LIMITED),
            Triple(500, "", V5Client.ErrorKind.SERVER),
            Triple(503, "", V5Client.ErrorKind.SERVER)
        )
        for ((code, body, expected) in cases) {
            http.route { V5HttpFake.Result(code, body) }
            val e = shouldThrow<V5Client.V5ApiException> { client().getConfig() }
            e.kind shouldBe expected
            e.httpCode shouldBe code
        }
    }

    @Test
    fun `a 429 surfaces the Retry-After header`() {
        http.route { V5HttpFake.Result(429, """{"error":"rate"}""", mapOf("Retry-After" to "30")) }

        val e = shouldThrow<V5Client.V5ApiException> { client().getConfig() }

        e.kind shouldBe V5Client.ErrorKind.RATE_LIMITED
        (e.message ?: "") shouldContain "Retry-After 30"
    }


    // §9 GET /rows (manifest)

    @Test
    fun `getManifest returns the live set and skips unreadable entries`() {
        val manifest = """
            {"rows":[
                {"id":"cal:20260101","ver":2,"ep":7},
                {"id":"CAL:invalid-charset","ver":1,"ep":1},
                {"id":{"x":1},"ver":1,"ep":1},
                {"ver":1,"ep":1},
                ["not-an-object"],
                {"id":"cal:20260102","ver":3,"ep":8}
            ]}
        """.trimIndent()
        http.route { ok(manifest) }

        val entries = client().getManifest()

        entries.map { it.id } shouldBe listOf("cal:20260101", "cal:20260102")
        entries.map { it.ver } shouldBe listOf(2L, 3L)
        entries.map { it.ep } shouldBe listOf(7L, 8L)
    }

    @Test
    fun `getManifest with no rows key is empty and a type-confused rows value is rejected`() {
        // absent "rows": empty live set (pre-existing behavior)
        http.route { ok("""{"nope":1}""") }
        client().getManifest() shouldBe emptyList()

        // type-confused "rows": contained as V5CryptoException, never a cast error
        for (body in listOf("""{"rows":"nope"}""", """{"rows":{"a":1}}""", """{"rows":42}""")) {
            http.route { ok(body) }
            try {
                client().getManifest()
                throw AssertionError("manifest body <$body> must be rejected")
            } catch (e: V5CryptoException) {
                // expected
            }
        }
    }


    // §9 GET /rows/{id}

    @Test
    fun `getRow returns the parsed envelope`() {
        val nonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 5).toByte() }
        val ct = ByteArray(48) { (it + 9).toByte() }
        http.route { ok(rowJson(ver = "4", ep = "7", nonce = """"${b64(nonce)}"""", ct = """"${b64(ct)}"""")) }

        val envelope = client().getRow("cal:20260101")!!

        envelope.id shouldBe "cal:20260101"
        envelope.ver shouldBe 4
        envelope.ep shouldBe 7
        envelope.nonce.contentEquals(nonce) shouldBe true
        envelope.ct.contentEquals(ct) shouldBe true
    }

    @Test
    fun `getRow returns null only on the authenticated 404 with not_found body`() {
        http.route { V5HttpFake.Result(404, """{"error":"not_found"}""") }
        client().getRow("cal:20260101").shouldBeNull()

        // the same status without a body is the §4 silent drop, not a missing row
        http.route { V5HttpFake.Result(404, "") }
        val e = shouldThrow<V5Client.V5ApiException> { client().getRow("cal:20260101") }
        e.kind shouldBe V5Client.ErrorKind.UNAUTHENTICATED
    }

    @Test
    fun `getRow rejects type-confused and malformed envelope fields`() {
        val variants = mapOf(
            "ver as object" to rowJson(ver = "{}"),
            "ver as string" to rowJson(ver = "\"1\""),
            "ep as object" to rowJson(ep = "{}"),
            "ep as string" to rowJson(ep = "\"7\""),
            "nonce as object" to rowJson(nonce = "{}"),
            "ct as array" to rowJson(ct = "[]"),
            "ct as non-base64" to rowJson(ct = "\"!!! not base64 !!!\"")
        )
        variants.forEach { (what, json) ->
            http.route { ok(json) }
            try {
                client().getRow("cal:20260101")
                throw AssertionError("row with $what must be rejected")
            } catch (e: V5CryptoException) {
                // expected
            }
        }
    }

}
