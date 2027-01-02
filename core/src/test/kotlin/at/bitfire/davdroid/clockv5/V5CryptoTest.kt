/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import android.util.Base64
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
class V5CryptoTest {

    // helpers

    /** Parses fixed test vectors; [V5Crypto.parseHexOrThrow] is itself exercised by every vector below. */
    private fun hex(s: String) = V5Crypto.parseHexOrThrow(s, "invalid hex in test vector")

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

    /** AES-256-GCM encryption used to build test fixtures; returns ct || 16-byte tag. */
    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, pt: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(V5Crypto.TAG_LEN * 8, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(pt)
    }

    /** §8.1 wrap layout: 12B nonce || 32B ct || 16B tag, AAD "boot". */
    private fun wrapAes1(aes1: ByteArray, kek: ByteArray): ByteArray {
        val nonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 0x20).toByte() }
        return nonce + aesGcmEncrypt(kek, nonce, "boot".toByteArray(Charsets.US_ASCII), aes1)
    }

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    /** Builds a valid password-protected invite (§8.6) for [aes1] under [password]. */
    private fun passwordInvite(
        aes1: ByteArray,
        password: String,
        ep: Long = 7,
        authUiHex: String = V5Crypto.V5Keys(aes1).authUiHex,
        mKiB: Int = 256,
        t: Int = 2,
        p: Int = 1
    ): String {
        val salt = ByteArray(V5Crypto.KDF_SALT_LEN) { (it + 1).toByte() }
        val kek = V5Crypto.argon2id(password.toCharArray(), salt, mKiB, t, p)
        val wrapped = wrapAes1(aes1, kek)
        return """{"v":1,"ep":$ep,"auth_ui":"$authUiHex","kdf":"argon2id","kdf_params":{"m_kib":$mKiB,"t":$t,"p":$p},""" +
            """"salt":"${salt.hex()}","wrapped":"${b64(wrapped)}"}"""
    }

    /** ≥ 40 character passwords per §2/§8.6. */
    private val password = "01234567890123456789012345678901234567890123456789"          // 50 chars
    private val otherPassword = "98765432109876543210987654321098765432109876543210"      // 50 chars
    private val aes1 = ByteArray(V5Crypto.MASTER_KEY_LEN) { (it * 3 + 5).toByte() }


    // HKDF-SHA256 (§3)

    @Test
    fun `hkdfSha256 matches RFC 5869 test case 1`() {
        // https://www.rfc-editor.org/rfc/rfc5869 Appendix A, Test Case 1
        val okm = V5Crypto.hkdfSha256(
            ikm = hex("0b".repeat(22)),
            salt = hex("000102030405060708090a0b0c"),
            info = hex("f0f1f2f3f4f5f6f7f8f9"),
            length = 42
        )
        okm.hex() shouldBe "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
            "34007208d5b887185865"
    }

    @Test
    fun `hkdfSha256 matches RFC 5869 test case 3 with zero-length salt and info`() {
        // https://www.rfc-editor.org/rfc/rfc5869 Appendix A, Test Case 3.
        // Matters because §3 derives every subkey with salt = "" (empty salt must
        // be treated as HashLen zero bytes, not rejected or used verbatim).
        val okm = V5Crypto.hkdfSha256(
            ikm = hex("0b".repeat(22)),
            salt = ByteArray(0),
            info = ByteArray(0),
            length = 42
        )
        okm.hex() shouldBe "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d" +
            "9d201395faa4b61a96c8"
    }

    @Test
    fun `hkdfSha256 rejects invalid output lengths and spans all 255 blocks`() {
        // RFC 5869 §2.3: output length is limited to 255 * HashLen
        shouldThrow<IllegalArgumentException> { V5Crypto.hkdfSha256(ByteArray(22), ByteArray(0), ByteArray(0), 0) }
        shouldThrow<IllegalArgumentException> { V5Crypto.hkdfSha256(ByteArray(22), ByteArray(0), ByteArray(0), 255 * 32 + 1) }
        V5Crypto.hkdfSha256(ByteArray(32), ByteArray(0), ByteArray(0), 255 * 32).size shouldBe 255 * 32
    }

    @Test
    fun `V5Keys derives the three phone-class subkeys with empty salt and clock-v5 domain info`() {
        val keys = V5Crypto.V5Keys(aes1)
        keys.aes1.contentEquals(aes1) shouldBe true
        keys.kData.contentEquals(V5Crypto.hkdfSha256(aes1, ByteArray(0), V5Crypto.DOMAIN_K_DATA.toByteArray(), 32)) shouldBe true
        keys.kC2u.contentEquals(V5Crypto.hkdfSha256(aes1, ByteArray(0), V5Crypto.DOMAIN_K_C2U.toByteArray(), 32)) shouldBe true
        keys.authUi.contentEquals(V5Crypto.hkdfSha256(aes1, ByteArray(0), V5Crypto.DOMAIN_AUTH_UI.toByteArray(), 32)) shouldBe true
        // §4: AUTH_UI bearer is 64 lowercase hex characters
        keys.authUiHex shouldBe keys.authUi.hex()
        keys.authUiHex.length shouldBe 64
        keys.authUiHex.matches(Regex("[0-9a-f]{64}")) shouldBe true
        // subkeys must be pairwise distinct
        setOf(keys.kData.hex(), keys.kC2u.hex(), keys.authUi.hex()).size shouldBe 3
    }

    @Test
    fun `V5Keys never derives or holds AUTH_CLOCK (spec §3 C5 key ledger)`() {
        // §3/C5: AUTH_CLOCK ("clock-v5/AUTH_CLOCK") is a clock-engine bearer;
        // a phone must derive ONLY K_data/K_c2u/AUTH_UI (the JS reference
        // crypto.js refuses AUTH_CLOCK on this class). The AUTH_CLOCK domain
        // string is exercised here via raw hkdf only — never through V5Keys.
        val keys = V5Crypto.V5Keys(aes1)
        val authClock = V5Crypto.hkdfSha256(aes1, ByteArray(0), "clock-v5/AUTH_CLOCK".toByteArray(Charsets.US_ASCII), 32)

        // the phone keys type exposes no AUTH_CLOCK field (or any clock-engine field)
        val fields = V5Crypto.V5Keys::class.java.declaredFields.map { it.name }
        fields.contains("authClock") shouldBe false
        fields.any { it.contains("clock", ignoreCase = true) } shouldBe false

        // the AUTH_CLOCK domain is not exported as a derivable domain either
        val domains = V5Crypto::class.java.fields.map { it.name }
        domains.contains("DOMAIN_AUTH_CLOCK") shouldBe false

        // and none of the retained phone subkeys is the AUTH_CLOCK key
        listOf(keys.kData, keys.kC2u, keys.authUi).forEach { subkey ->
            subkey.contentEquals(authClock) shouldBe false
        }
    }


    // AES-256-GCM (§6)

    @Test
    fun `decryptAesGcm matches GCM spec test case 4 without AAD`() {
        // McGrew/Viega "The Galois/Counter Mode of Operation (GCM)", Appendix B,
        // Test Case 4 (256-bit key); the spec is hosted by NIST:
        // https://csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf
        val pt = V5Crypto.decryptAesGcm(
            key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
            nonce = hex("cafebabefacedbaddecaf888"),
            aad = ByteArray(0),
            ct = hex(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad" +   // ciphertext
                    "b094dac5d93471bdec1a502270e3cc6c"                                    // tag
            )
        )
        pt!!.hex() shouldBe "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    }

    @Test
    fun `decryptAesGcm matches GCM spec test case 5 with AAD`() {
        // Same source as above, Appendix B, Test Case 5 (256-bit key, 20-byte AAD);
        // exercises the AAD path used for §6 row envelopes and the §8.1 "boot" wrap.
        val pt = V5Crypto.decryptAesGcm(
            key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
            nonce = hex("cafebabefacedbaddecaf888"),
            aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
            ct = hex(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" +           // ciphertext
                    "76fc6ece0f4e1768cddf8853bb2d551b"                                    // tag
            )
        )
        pt!!.hex() shouldBe "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    }

    @Test
    fun `decryptAesGcm round-trips a row-shaped AAD payload`() {
        val key = ByteArray(32) { (it * 7 + 1).toByte() }
        val nonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 100).toByte() }
        val aad = V5Crypto.rowAad("cal:20260101", 3, 2)
        val pt = ByteArray(200) { (it % 251).toByte() }
        val ct = aesGcmEncrypt(key, nonce, aad, pt)
        V5Crypto.decryptAesGcm(key, nonce, aad, ct)!!.contentEquals(pt) shouldBe true
    }

    @Test
    fun `decryptAesGcm returns null on tampered tag or ciphertext`() {
        val key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        val nonce = hex("cafebabefacedbaddecaf888")
        val ct = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad" +
                "b094dac5d93471bdec1a502270e3cc6c"
        )

        // tampered tag (last byte)
        val badTag = ct.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        V5Crypto.decryptAesGcm(key, nonce, ByteArray(0), badTag) shouldBe null

        // tampered ciphertext (middle byte)
        val badCt = ct.copyOf().also { it[40] = (it[40].toInt() xor 0x80).toByte() }
        V5Crypto.decryptAesGcm(key, nonce, ByteArray(0), badCt) shouldBe null
    }

    @Test
    fun `decryptAesGcm returns null on wrong key, wrong AAD or malformed inputs`() {
        val key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        val nonce = hex("cafebabefacedbaddecaf888")
        val ct = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" +
                "76fc6ece0f4e1768cddf8853bb2d551b"
        )
        val aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")

        // correct combination works
        V5Crypto.decryptAesGcm(key, nonce, aad, ct).shouldNotBeNull()

        // wrong key
        V5Crypto.decryptAesGcm(ByteArray(32) { (it + 9).toByte() }, nonce, aad, ct) shouldBe null
        // wrong AAD
        V5Crypto.decryptAesGcm(key, nonce, "boot".toByteArray(), ct) shouldBe null
        // wrong nonce
        V5Crypto.decryptAesGcm(key, hex("000000000000000000000000"), aad, ct) shouldBe null
        // malformed inputs (never throw)
        V5Crypto.decryptAesGcm(ByteArray(16), nonce, aad, ct) shouldBe null            // key too short
        V5Crypto.decryptAesGcm(key, ByteArray(11), aad, ct) shouldBe null              // nonce too short
        V5Crypto.decryptAesGcm(key, nonce, aad, ByteArray(15)) shouldBe null           // ct shorter than tag
    }

    @Test
    fun `unwrapAes1 round-trips the 60-byte boot wrap`() {
        val kek = ByteArray(32) { (it + 17).toByte() }
        V5Crypto.unwrapAes1(wrapAes1(aes1, kek), kek)!!.contentEquals(aes1) shouldBe true
        // shape violations are rejected
        V5Crypto.unwrapAes1(ByteArray(59), kek) shouldBe null
        V5Crypto.unwrapAes1(wrapAes1(aes1, kek), ByteArray(31)) shouldBe null
        // wrong KEK fails authentication
        V5Crypto.unwrapAes1(wrapAes1(aes1, kek), ByteArray(32) { (it + 1).toByte() }) shouldBe null
    }


    // row envelope AAD (§6)

    @Test
    fun `rowAad builds u8 len + ASCII id + u32be ver + u32be ep`() {
        // hand-computed expectation for id "cal:20260315", ver 6, ep 1:
        // 0c | "cal:20260315" | 00 00 00 06 | 00 00 00 01
        val aad = V5Crypto.rowAad("cal:20260315", 6, 1)
        aad shouldBe byteArrayOf(
            0x0c,
            0x63, 0x61, 0x6c, 0x3a, 0x32, 0x30, 0x32, 0x36, 0x30, 0x33, 0x31, 0x35,   // ASCII "cal:20260315"
            0x00, 0x00, 0x00, 0x06,                                                     // u32be ver
            0x00, 0x00, 0x00, 0x01                                                      // u32be ep
        )

        // u32 boundary values
        V5Crypto.rowAad("a", 0xFFFFFFFFL, 0xFFFFFFFFL) shouldBe byteArrayOf(
            1, 0x61,
            0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
            0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte()
        )

        // ids outside the u8 length range are rejected
        shouldThrow<IllegalArgumentException> { V5Crypto.rowAad("", 1, 1) }
        shouldThrow<IllegalArgumentException> { V5Crypto.rowAad("a".repeat(256), 1, 1) }
    }


    // KDFs (§2)

    @Test
    fun `argon2id matches the phc-winner-argon2 reference test vectors`() {
        // Reference implementation test suite (Argon2id, version 0x13, no secret /
        // associated data — the input shape of the clock-v5 KDF, which per the
        // protocol spec only takes password + salt + m/t/p):
        // https://github.com/P-H-C/phc-winner-argon2/blob/master/src/test.c
        //
        // Note: the RFC 9106 §5.3.2 Argon2id vector (m=65536, t=3, p=4) cannot be
        // used here because it mixes in an Argon2 secret and associated data
        // (https://www.rfc-editor.org/rfc/rfc9106), which the clock-v5 invite
        // format does not carry.
        fun argon2(password: String, mKiB: Int, t: Int, p: Int) =
            V5Crypto.argon2id(password.toCharArray(), "somesalt".toByteArray(Charsets.US_ASCII), mKiB, t, p).hex()

        argon2("password", 65536, 2, 1) shouldBe "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"
        argon2("password", 256, 2, 2) shouldBe "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037"
        argon2("password", 65536, 1, 1) shouldBe "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98"
    }

    @Test
    fun `pbkdf2Sha256 matches the RFC 7914 test vectors`() {
        // https://www.rfc-editor.org/rfc/rfc7914 Section 11 (PBKDF2-HMAC-SHA-256);
        // our KDF_LEGACY derives 32 bytes, i.e. the first half of the 64-byte vectors.
        V5Crypto.pbkdf2Sha256("passwd".toCharArray(), "salt".toByteArray(), 1).hex() shouldBe
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        V5Crypto.pbkdf2Sha256("Password".toCharArray(), "NaCl".toByteArray(), 80_000).hex() shouldBe
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
    }


    // invite parsing and unlock (§8.6)

    @Test
    fun `parses and unlocks a valid password-protected invite`() {
        val invite = V5Crypto.V5Invite.parse(passwordInvite(aes1, password, ep = 7))
        invite.passwordProtected shouldBe true
        invite.ep shouldBe 7
        invite.authUiHex shouldBe V5Crypto.V5Keys(aes1).authUiHex

        val keys = invite.unlock(password)
        keys.aes1.contentEquals(aes1) shouldBe true
        keys.authUiHex shouldBe invite.authUiHex
    }

    @Test
    fun `parses and unlocks a valid passwordless invite and ignores unknown fields`() {
        // §5 forward compatibility: unknown fields must be ignored
        val json = """{"v":1,"ep":3,"auth_ui":"${V5Crypto.V5Keys(aes1).authUiHex}",""" +
            """"aes1":"${b64(aes1)}","future_field":{"x":[1,2]}}"""
        val invite = V5Crypto.V5Invite.parse(json)
        invite.passwordProtected shouldBe false
        invite.ep shouldBe 3
        invite.unlock(null).aes1.contentEquals(aes1) shouldBe true
    }

    @Test
    fun `unlock rejects a wrong password`() {
        val invite = V5Crypto.V5Invite.parse(passwordInvite(aes1, password))
        val e = shouldThrow<V5CryptoException> { invite.unlock(otherPassword) }
        (e.message ?: "") shouldContain "wrong password"
    }

    @Test
    fun `unlock enforces the 40 character password gate`() {
        val invite = V5Crypto.V5Invite.parse(passwordInvite(aes1, password))
        val tooShort = shouldThrow<V5CryptoException> { invite.unlock("x".repeat(39)) }
        (tooShort.message ?: "") shouldContain "at least 40 characters"
        val missing = shouldThrow<V5CryptoException> { invite.unlock(null) }
        (missing.message ?: "") shouldContain "at least 40 characters"
    }

    @Test
    fun `unlock rejects an invite whose AUTH_UI does not match the derived key`() {
        // passwordless invite with a well-formed but inconsistent auth_ui
        val json = """{"v":1,"ep":1,"auth_ui":"${"11".repeat(32)}","aes1":"${b64(aes1)}"}"""
        val invite = V5Crypto.V5Invite.parse(json)
        val e = shouldThrow<V5CryptoException> { invite.unlock(null) }
        (e.message ?: "") shouldContain "AUTH_UI mismatch"
    }

    @Test
    fun `unlock works with the legacy pbkdf2 read-compat KDF`() {
        val salt = ByteArray(V5Crypto.KDF_SALT_LEN) { (it + 2).toByte() }
        val kek = V5Crypto.pbkdf2Sha256(password.toCharArray(), salt, V5Crypto.PBKDF2_MIN_ITERS)
        val json = """{"v":1,"ep":1,"auth_ui":"${V5Crypto.V5Keys(aes1).authUiHex}",""" +
            """"kdf":"pbkdf2","kdf_params":{"iters":${V5Crypto.PBKDF2_MIN_ITERS}},""" +
            """"salt":"${salt.hex()}","wrapped":"${b64(wrapAes1(aes1, kek))}"}"""
        V5Crypto.V5Invite.parse(json).unlock(password).aes1.contentEquals(aes1) shouldBe true
    }

    @Test
    fun `parse rejects malformed and non-object JSON`() {
        shouldThrow<V5CryptoException> { V5Crypto.V5Invite.parse("") }
        shouldThrow<V5CryptoException> { V5Crypto.V5Invite.parse("{") }
        // valid JSON, but not an object
        shouldThrow<V5CryptoException> { V5Crypto.V5Invite.parse("[1,2,3]") }
    }

    @Test
    fun `parse rejects ep outside the u32 range (9a R4)`() {
        for (badEp in longArrayOf(0, -1, 0xFFFFFFFFL + 1)) {
            val e = shouldThrow<V5CryptoException> { V5Crypto.V5Invite.parse(passwordInvite(aes1, password, ep = badEp)) }
            (e.message ?: "") shouldContain "invalid epoch"
        }
    }

    @Test
    fun `parse rejects bad invite shapes`() {
        val authUi = V5Crypto.V5Keys(aes1).authUiHex
        val salt = ByteArray(V5Crypto.KDF_SALT_LEN) { (it + 1).toByte() }
        val wrapped = b64(wrapAes1(aes1, ByteArray(32) { (it + 3).toByte() }))
        val saltHex = salt.hex()

        val badInvites = mapOf(
            "missing version" to """{"ep":1,"auth_ui":"$authUi","aes1":"${b64(aes1)}"}""",
            "unsupported version" to """{"v":2,"ep":1,"auth_ui":"$authUi","aes1":"${b64(aes1)}"}""",
            "missing auth_ui" to """{"v":1,"ep":1,"aes1":"${b64(aes1)}"}""",
            "auth_ui too short" to """{"v":1,"ep":1,"auth_ui":"${"ab".repeat(16)}","aes1":"${b64(aes1)}"}""",
            "auth_ui not hex" to """{"v":1,"ep":1,"auth_ui":"${"zz".repeat(32)}","aes1":"${b64(aes1)}"}""",
            "aes1 wrong length" to """{"v":1,"ep":1,"auth_ui":"$authUi","aes1":"${b64(ByteArray(16))}"}""",
            "neither aes1 nor kdf" to """{"v":1,"ep":1,"auth_ui":"$authUi"}""",
            "missing kdf_params" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"argon2id"}""",
            "argon2id non-positive parameters" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"argon2id","kdf_params":{"m_kib":0,"t":3,"p":1},"salt":"$saltHex","wrapped":"$wrapped"}""",
            "unknown kdf" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"scrypt","kdf_params":{},"salt":"$saltHex","wrapped":"$wrapped"}""",
            "salt wrong length" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"argon2id","kdf_params":{"m_kib":256,"t":2,"p":1},"salt":"${"ab".repeat(15)}","wrapped":"$wrapped"}""",
            "wrapped wrong length" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"argon2id","kdf_params":{"m_kib":256,"t":2,"p":1},"salt":"$saltHex","wrapped":"${b64(ByteArray(59))}"}""",
            "pbkdf2 below read-compat floor" to """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":"pbkdf2","kdf_params":{"iters":599999},"salt":"$saltHex","wrapped":"$wrapped"}"""
        )
        badInvites.forEach { (what, json) ->
            try {
                V5Crypto.V5Invite.parse(json)
                throw AssertionError("invite with $what must be rejected")
            } catch (e: V5CryptoException) {
                // expected
            }
        }
    }

    @Test
    fun `parse contains type-confused fields as V5CryptoException (9a R4)`() {
        // A type-confused field (e.g. "auth_ui" as an object, or "ep" as a
        // string/float) must be rejected as V5CryptoException — it used to
        // escape as an IllegalStateException/IllegalArgumentException from
        // the jsonPrimitive/jsonObject casts.
        val authUi = V5Crypto.V5Keys(aes1).authUiHex

        fun passwordless(
            v: String = "1",
            ep: String = "1",
            authUiField: String = "\"$authUi\"",
            aes1Field: String = "\"${b64(aes1)}\""
        ) = """{"v":$v,"ep":$ep,"auth_ui":$authUiField,"aes1":$aes1Field}"""

        val saltHex = ByteArray(V5Crypto.KDF_SALT_LEN) { (it + 1).toByte() }.hex()

        fun passwordProtected(
            kdf: String = "\"argon2id\"",
            kdfParams: String = """{"m_kib":256,"t":2,"p":1}""",
            salt: String = "\"$saltHex\"",
            wrapped: String = "\"${b64(ByteArray(V5Crypto.WRAPPED_LEN))}\""
        ) = """{"v":1,"ep":1,"auth_ui":"$authUi","kdf":$kdf,"kdf_params":$kdfParams,"salt":$salt,"wrapped":$wrapped}"""

        val variants = mapOf(
            "v as object" to passwordless(v = "{}"),
            "v as string" to passwordless(v = "\"1\""),
            "v as float" to passwordless(v = "1.5"),
            "ep as object" to passwordless(ep = "{}"),
            "ep as float" to passwordless(ep = "1.5"),
            "ep as string" to passwordless(ep = "\"1\""),
            "ep as null" to passwordless(ep = "null"),
            "auth_ui as object" to passwordless(authUiField = "{}"),
            "auth_ui as array" to passwordless(authUiField = "[]"),
            "auth_ui as number" to passwordless(authUiField = "1234567890123456789012345678901234567890123456789012345678901234"),
            "auth_ui as null" to passwordless(authUiField = "null"),
            "aes1 as object" to passwordless(aes1Field = "{}"),
            "aes1 as non-base64" to passwordless(aes1Field = "\"!!! not base64 !!!\""),
            "kdf as object" to passwordProtected(kdf = "{}"),
            "kdf_params as string" to passwordProtected(kdfParams = "\"argon2id\""),
            "kdf_params as array" to passwordProtected(kdfParams = "[]"),
            "m_kib as object" to passwordProtected(kdfParams = """{"m_kib":{},"t":2,"p":1}"""),
            "m_kib as null" to passwordProtected(kdfParams = """{"m_kib":null,"t":2,"p":1}"""),
            "t as array" to passwordProtected(kdfParams = """{"m_kib":256,"t":[2],"p":1}"""),
            "salt as array" to passwordProtected(salt = "[]"),
            "wrapped as object" to passwordProtected(wrapped = "{}"),
            "wrapped as number" to passwordProtected(wrapped = "60"),
            "wrapped as non-base64" to passwordProtected(wrapped = "\"!!! not base64 !!!\"")
        )
        variants.forEach { (what, json) ->
            try {
                V5Crypto.V5Invite.parse(json)
                throw AssertionError("invite with $what must be rejected")
            } catch (e: V5CryptoException) {
                // expected: contained, never a cast error
            }
        }
    }

}
