/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import android.util.Base64
import at.bitfire.davdroid.network.lenientJson
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic helpers and credential handling for the clock-v5 protocol
 * (protocol specification 5.1 – see PROTOCOL_v5.0.txt in the clock-server repository).
 *
 * Implements:
 *  - §3 HKDF-SHA256 key hierarchy with "clock-v5/<domain>" info strings,
 *  - §6 row envelope AAD,
 *  - §8.1 AES1 unwrap (60 byte blob, AAD "boot"),
 *  - §8.6 phone invite parsing and unlock (password and passwordless path,
 *    AUTH_UI cross-check, >= 40 character password gate).
 *
 * All symmetric crypto is AES-256-GCM via javax.crypto (L2); Argon2id uses the
 * BouncyCastle lightweight API (no JCE provider registration).
 */
object V5Crypto {

    /** §2: master key AES1 length */
    const val MASTER_KEY_LEN = 32

    /** §2: KDF salt length */
    const val KDF_SALT_LEN = 16

    /** §2: 60 bytes = 12B nonce || 32B ct || 16B tag */
    const val WRAPPED_LEN = 60

    /** §2 */
    const val NONCE_LEN = 12
    const val TAG_LEN = 16

    /** §2: bearer tokens are 32 bytes, transported as 64 lowercase hex characters */
    const val AUTH_TOKEN_LEN = 32
    const val AUTH_TOKEN_HEX_LEN = 64

    /** §2: user-chosen password floor */
    const val PASSWORD_LEN_MIN = 40

    /** §2: PBKDF2 legacy KDF is read-compat only and must not be weaker than this */
    const val PBKDF2_MIN_ITERS = 600_000

    /** §3 key domain strings */
    const val DOMAIN_K_DATA = "clock-v5/K_data"
    const val DOMAIN_K_C2U = "clock-v5/K_c2u"
    const val DOMAIN_AUTH_UI = "clock-v5/AUTH_UI"

    /** §8.1: AAD used when AES1 is wrapped under the KEK */
    private val WRAP_AAD = "boot".toByteArray(Charsets.US_ASCII)

    private val HEX_DIGITS = "0123456789abcdef".toCharArray()


    /**
     * Key set derived from the master key AES1, §3: every subkey is
     * HKDF-SHA256(ikm = AES1, salt = "", info = "clock-v5/<domain>").
     *
     * §3/C5 key ledger: this is the phone class — it derives ONLY
     * K_data/K_c2u/AUTH_UI. AUTH_CLOCK is reserved for the clock engine
     * and must never be derived or held by a phone (the JS reference
     * crypto.js refuses it on this class).
     */
    class V5Keys(val aes1: ByteArray) {

        val kData: ByteArray = subkey(DOMAIN_K_DATA)
        val kC2u: ByteArray = subkey(DOMAIN_K_C2U)
        val authUi: ByteArray = subkey(DOMAIN_AUTH_UI)

        /** AUTH_UI bearer as 64 lowercase hex characters (§4). */
        val authUiHex: String = authUi.toLowercaseHex()

        private fun subkey(domain: String) =
            hkdfSha256(aes1, ByteArray(0), domain.toByteArray(Charsets.US_ASCII), MASTER_KEY_LEN)
    }


    // generic primitives

    /**
     * HKDF-SHA256 extract-and-expand (RFC 5869). An empty salt is treated as
     * HashLen zero bytes, as required by the RFC.
     */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "invalid HKDF output length" }

        val prk = hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

        val okm = ByteArray(length)
        var t = ByteArray(0)
        var generated = 0
        var counter = 1
        while (generated < length) {
            t = hmacSha256(prk, t + info + byteArrayOf(counter.toByte()))
            val toCopy = minOf(32, length - generated)
            System.arraycopy(t, 0, okm, generated, toCopy)
            generated += toCopy
            counter++
        }
        return okm
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /**
     * AES-256-GCM decryption; [ct] includes the 16 byte tag. Returns `null` on
     * authentication failure (wrong key, wrong AAD, …) instead of throwing, so that
     * callers can keep their cache on transient decrypt failures (§9a R3).
     */
    fun decryptAesGcm(key: ByteArray, nonce: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray? {
        if (key.size != MASTER_KEY_LEN || nonce.size != NONCE_LEN || ct.size < TAG_LEN)
            return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LEN * 8, nonce))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            cipher.doFinal(ct)
        } catch (e: GeneralSecurityException) {
            null
        }
    }

    /** Argon2id KDF, §2 KDF_DEFAULT (m=65536 KiB, t=3, p=1 unless overridden by config). */
    fun argon2id(password: CharArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKiB)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val kek = ByteArray(MASTER_KEY_LEN)
        generator.generateBytes(password, kek)
        return kek
    }

    /** PBKDF2-HMAC-SHA256 (§2 KDF_LEGACY, read-compat only). */
    fun pbkdf2Sha256(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(PBEKeySpec(password, salt, iterations, MASTER_KEY_LEN * 8)).encoded
    }

    /**
     * Unwraps AES1 from the config/invite "wrapped" blob (§8.1):
     * 60 bytes = 12B nonce || 32B ct || 16B tag, AES-256-GCM under the KEK, AAD "boot".
     */
    fun unwrapAes1(wrapped: ByteArray, kek: ByteArray): ByteArray? {
        if (wrapped.size != WRAPPED_LEN || kek.size != MASTER_KEY_LEN)
            return null
        return decryptAesGcm(kek, wrapped.copyOfRange(0, NONCE_LEN), WRAP_AAD, wrapped.copyOfRange(NONCE_LEN, WRAPPED_LEN))
    }

    /**
     * Row envelope AAD (§6):
     * u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep)
     */
    fun rowAad(id: String, ver: Long, ep: Long): ByteArray {
        val idBytes = id.toByteArray(Charsets.US_ASCII)
        require(idBytes.size in 1..255) { "row id length out of range" }
        return byteArrayOf(idBytes.size.toByte()) + idBytes + u32be(ver) + u32be(ep)
    }

    private fun u32be(v: Long) = byteArrayOf(
        (v ushr 24).toByte(),
        (v ushr 16).toByte(),
        (v ushr 8).toByte(),
        v.toByte()
    )


    // invite handling (§8.6)

    /** KDF parameters as carried in the invite and in /config (§2, §8.1). */
    sealed interface KdfParams {
        data class Argon2id(val memoryKiB: Int, val iterations: Int, val parallelism: Int) : KdfParams
        data class Pbkdf2(val iterations: Int) : KdfParams
    }

    /**
     * Phone invite as rendered by the CLI/clock as a QR code (§8.6), v1.
     * Two variants:
     *  - password-protected: [kdf], [salt] and [wrapped] present; unlock needs the
     *    >= 40 character password,
     *  - passwordless: [aes1] carries the master key directly.
     */
    class V5Invite(
        /** key epoch the invite was issued at; compared against /config ep after unlock */
        val ep: Long,
        /** AUTH_UI bearer as 64 lowercase hex characters, cross-checked after derivation */
        val authUiHex: String,
        val passwordProtected: Boolean,
        private val kdf: KdfParams?,
        private val salt: ByteArray?,
        private val wrapped: ByteArray?,
        private val aes1: ByteArray?
    ) {

        companion object {

            /**
             * Parses and shape-validates an invite JSON object (§8.6, §9a R4:
             * server/config-provided clear fields must be validated before use).
             * Unknown fields are ignored (§5 forward compatibility).
             *
             * §9a R4 type checks are explicit: a type-confused field (e.g.
             * "auth_ui" as an object, or "ep" as a string) is rejected as
             * [V5CryptoException] and never escapes as a runtime cast error.
             *
             * @throws V5CryptoException when the object is not a well-formed v1 invite
             */
            fun parse(json: String): V5Invite {
                val root = try {
                    lenientJson.parseToJsonElement(json) as? JsonObject
                } catch (e: SerializationException) {
                    null
                } ?: throw V5CryptoException("invite is not a JSON object")

                /** String-typed field; null when absent or type-confused. */
                fun stringField(name: String) =
                    (root[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

                /** Numeric u32 field; type-confused values (object/array/string) are rejected. */
                fun u32Field(name: String) =
                    (root[name] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
                        ?: throw V5CryptoException("invite: missing or invalid $name")

                val version = u32Field("v")
                if (version != 1L)
                    throw V5CryptoException("invite: unsupported version $version")

                val ep = u32Field("ep")
                if (ep !in 1..U32_MAX)
                    throw V5CryptoException("invite: invalid epoch")

                val authUiHex = stringField("auth_ui")
                    ?: throw V5CryptoException("invite: missing auth_ui")
                val authUi = parseHexOrThrow(authUiHex, "invite: invalid auth_ui")
                if (authUi.size != AUTH_TOKEN_LEN)
                    throw V5CryptoException("invite: auth_ui must be $AUTH_TOKEN_HEX_LEN hex characters")

                // passwordless variant: AES1 arrives directly
                stringField("aes1")?.let { aes1B64 ->
                    val aes1 = decodeBase64OrThrow(aes1B64, "invite: invalid aes1")
                    if (aes1.size != MASTER_KEY_LEN)
                        throw V5CryptoException("invite: aes1 must be $MASTER_KEY_LEN bytes")
                    return V5Invite(ep, authUiHex, false, null, null, null, aes1)
                }

                // password variant: KDF + salt + wrapped AES1
                val kdfName = stringField("kdf")
                    ?: throw V5CryptoException("invite: neither aes1 nor kdf present")
                val params = root["kdf_params"] as? JsonObject
                    ?: throw V5CryptoException("invite: missing or invalid kdf_params")
                val kdf = when (kdfName) {
                    "argon2id" -> {
                        val mKiB = (params["m_kib"] as? JsonPrimitive)?.intOrNull
                            ?: throw V5CryptoException("invite: missing or invalid m_kib")
                        val t = (params["t"] as? JsonPrimitive)?.intOrNull
                            ?: throw V5CryptoException("invite: missing or invalid t")
                        val p = (params["p"] as? JsonPrimitive)?.intOrNull
                            ?: throw V5CryptoException("invite: missing or invalid p")
                        if (mKiB <= 0 || t <= 0 || p <= 0)
                            throw V5CryptoException("invite: invalid argon2id parameters")
                        KdfParams.Argon2id(mKiB, t, p)
                    }
                    "pbkdf2" -> {
                        // legacy read-compat KDF, §2: must not be weaker than the floor
                        val iters = (params["iters"] as? JsonPrimitive)?.intOrNull
                            ?: throw V5CryptoException("invite: missing or invalid iters")
                        if (iters < PBKDF2_MIN_ITERS)
                            throw V5CryptoException("invite: pbkdf2 iterations below read-compat floor")
                        KdfParams.Pbkdf2(iters)
                    }
                    else -> throw V5CryptoException("invite: unknown kdf $kdfName")
                }

                val salt = parseHexOrThrow(stringField("salt") ?: throw V5CryptoException("invite: missing salt"), "invite: invalid salt")
                if (salt.size != KDF_SALT_LEN)
                    throw V5CryptoException("invite: salt must be ${KDF_SALT_LEN * 2} hex characters")

                val wrapped = decodeBase64OrThrow(stringField("wrapped") ?: throw V5CryptoException("invite: missing wrapped"), "invite: invalid wrapped")
                if (wrapped.size != WRAPPED_LEN)
                    throw V5CryptoException("invite: wrapped must be $WRAPPED_LEN bytes")

                return V5Invite(ep, authUiHex, true, kdf, salt, wrapped, null)
            }
        }

        /**
         * Derives the key set from the invite (§8.6):
         *  - password path: KEK = KDF(password >= [PASSWORD_LEN_MIN] chars, salt),
         *    unwrap AES1 from [wrapped] with AAD "boot",
         *  - passwordless path: AES1 is taken from the invite directly,
         *  then derives the §3 subkeys and cross-checks the derived AUTH_UI
         *  against the invite's AUTH_UI (constant-time).
         *
         * @throws V5CryptoException on password gate violation, wrong password
         * (AES1 unwrap fails) or AUTH_UI mismatch
         */
        fun unlock(password: String?): V5Keys {
            val aes1 = if (passwordProtected) {
                if (password == null || password.length < PASSWORD_LEN_MIN)
                    throw V5CryptoException("password must be at least $PASSWORD_LEN_MIN characters")
                val kek = when (val params = kdf!!) {
                    is KdfParams.Argon2id ->
                        argon2id(password.toCharArray(), salt!!, params.memoryKiB, params.iterations, params.parallelism)
                    is KdfParams.Pbkdf2 ->
                        pbkdf2Sha256(password.toCharArray(), salt!!, params.iterations)
                }
                unwrapAes1(wrapped!!, kek)
                    ?: throw V5CryptoException("wrong password (could not unwrap AES1)")
            } else
                aes1!!

            val keys = V5Keys(aes1)

            // §8.6: derived AUTH_UI must match the invite's AUTH_UI
            if (!MessageDigest.isEqual(keys.authUiHex.toByteArray(), authUiHex.toByteArray()))
                throw V5CryptoException("AUTH_UI mismatch (invite is inconsistent)")

            return keys
        }
    }


    // encoding helpers

    fun parseHexOrThrow(hex: String, message: String): ByteArray {
        if (hex.isEmpty() || hex.length % 2 != 0)
            throw V5CryptoException(message)
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToIntOrNull(16)
            val lo = hex[i * 2 + 1].digitToIntOrNull(16)
            if (hi == null || lo == null)
                throw V5CryptoException(message)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun decodeBase64OrThrow(b64: String, message: String): ByteArray = try {
        Base64.decode(b64, Base64.DEFAULT)
    } catch (e: IllegalArgumentException) {
        throw V5CryptoException(message)
    }

    fun ByteArray.toLowercaseHex(): String {
        val sb = StringBuilder(size * 2)
        for (b in this) {
            val v = b.toInt() and 0xff
            sb.append(HEX_DIGITS[v ushr 4]).append(HEX_DIGITS[v and 0x0f])
        }
        return sb.toString()
    }

}

/** u32 value range (§2 VER_WIDTH/EPOCH_WIDTH). */
const val U32_MAX = 0xFFFFFFFFL

/**
 * Clock-v5 crypto/credential failure. The [message] is safe to show to the user
 * (it never includes key material).
 */
class V5CryptoException(message: String) : Exception(message)
