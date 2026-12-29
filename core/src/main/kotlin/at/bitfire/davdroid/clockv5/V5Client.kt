/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import at.bitfire.davdroid.network.lenientJson
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.util.logging.Logger

/**
 * HTTP client for the clock-v5 protocol (protocol specification 5.1).
 *
 * Implements the reader surface:
 *  - §4 Bearer authentication (AUTH_UI, 64 lowercase hex characters),
 *  - §5 error mapping (incl. the empty-404 silent drop vs the authenticated
 *    404 with "not_found" body),
 *  - §8.2 GET /config,
 *  - §9 GET /rows (manifest, the live set per §9a R2) and GET /rows/{id}.
 *
 * Read-only: DAVx5's clock-v5 integration never writes rows (the clock and
 * DAVx5-as-writer roles are separate; v1 of this integration is import-only).
 */
class V5Client(
    val baseUrl: HttpUrl,
    private val bearerHex: String,
    private val httpClient: OkHttpClient = OkHttpClient()
) {

    private val logger = Logger.getLogger(V5Client::class.java.name)

    init {
        require(bearerHex.length == V5Crypto.AUTH_TOKEN_HEX_LEN) { "bearer must be ${V5Crypto.AUTH_TOKEN_HEX_LEN} hex characters" }
    }

    /** §5 error classes, mapped from HTTP status + JSON error body. */
    enum class ErrorKind {
        /** empty 404: bearer gate failed (§4 silent drop) */
        UNAUTHENTICATED,

        /** 404 with body: authenticated but missing resource */
        NOT_FOUND,

        /** 400 {"error":"stale_epoch"} */
        STALE_EPOCH,

        /** 429 {"error":"rate"}: backoff, not a failure */
        RATE_LIMITED,

        /** other 400 */
        BAD_REQUEST,

        /** 403 empty: capability violation */
        FORBIDDEN,

        /** 5xx */
        SERVER
    }

    class V5ApiException(val kind: ErrorKind, val httpCode: Int, message: String) : Exception(message)

    /** §8.2 GET /config response (clear params only; shape-validated per §9a R4). */
    class V5Config(
        val kdf: String,
        val kdfParams: V5Crypto.KdfParams,
        val salt: ByteArray,
        val wrapped: ByteArray,
        val ep: Long,
        val ver: Long
    )

    /** §9 GET /rows manifest entry. */
    class V5ManifestEntry(val id: String, val ver: Long, val ep: Long)

    /** §6 row envelope. */
    class V5Envelope(val id: String, val ver: Long, val ep: Long, val nonce: ByteArray, val ct: ByteArray)


    /**
     * §8.2 GET /config. Fetch at every unlock and every sync-session start
     * (ep is the write authority).
     *
     * §9a R4 type checks are explicit: a type-confused field (e.g. "kdf" as
     * an object, or "ep" as a string) is rejected as [V5CryptoException] and
     * never escapes as a runtime cast error.
     *
     * @throws V5ApiException on protocol-level errors
     * @throws V5CryptoException when the response is not a well-formed config
     */
    fun getConfig(): V5Config {
        val root = getJson("config")

        /** String-typed field; null when absent or type-confused. */
        fun stringField(name: String) =
            (root[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

        /** Numeric u32 field; type-confused values (object/array/string) are rejected. */
        fun u32Field(name: String) =
            (root[name] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
                ?: throw V5CryptoException("config: missing or invalid $name")

        val kdf = stringField("kdf") ?: throw V5CryptoException("config: missing kdf")
        val params = root["kdf_params"] as? JsonObject
            ?: throw V5CryptoException("config: missing or invalid kdf_params")
        val kdfParams = when (kdf) {
            "argon2id" -> {
                val mKiB = (params["m_kib"] as? JsonPrimitive)?.intOrNull ?: throw V5CryptoException("config: missing or invalid m_kib")
                val t = (params["t"] as? JsonPrimitive)?.intOrNull ?: throw V5CryptoException("config: missing or invalid t")
                val p = (params["p"] as? JsonPrimitive)?.intOrNull ?: throw V5CryptoException("config: missing or invalid p")
                if (mKiB <= 0 || t <= 0 || p <= 0)
                    throw V5CryptoException("config: invalid argon2id parameters")
                V5Crypto.KdfParams.Argon2id(mKiB, t, p)
            }
            "pbkdf2" -> {
                // §2 KDF_LEGACY: read-compat only
                val iters = (params["iters"] as? JsonPrimitive)?.intOrNull ?: throw V5CryptoException("config: missing or invalid iters")
                if (iters < V5Crypto.PBKDF2_MIN_ITERS)
                    throw V5CryptoException("config: pbkdf2 iterations below read-compat floor")
                V5Crypto.KdfParams.Pbkdf2(iters)
            }
            else -> throw V5CryptoException("config: unknown kdf $kdf")
        }

        val salt = V5Crypto.parseHexOrThrow(stringField("salt") ?: throw V5CryptoException("config: missing salt"), "config: invalid salt")
        if (salt.size != V5Crypto.KDF_SALT_LEN)
            throw V5CryptoException("config: salt must be ${V5Crypto.KDF_SALT_LEN * 2} hex characters")

        val wrapped = V5Crypto.decodeBase64OrThrow(stringField("wrapped") ?: throw V5CryptoException("config: missing wrapped"), "config: invalid wrapped")
        if (wrapped.size != V5Crypto.WRAPPED_LEN)
            throw V5CryptoException("config: wrapped must be ${V5Crypto.WRAPPED_LEN} bytes")

        // §9a R4: never accept ep = 0 or out-of-range values
        val ep = u32Field("ep")
        if (ep !in 1..U32_MAX)
            throw V5CryptoException("config: invalid ep")
        val ver = u32Field("ver")
        if (ver !in 1..U32_MAX)
            throw V5CryptoException("config: invalid ver")

        return V5Config(kdf, kdfParams, salt, wrapped, ep, ver)
    }

    /**
     * §9 GET /rows: the manifest (clear metadata only), which is the live set
     * of rows per §9a R2 (an id absent from the manifest is deleted).
     *
     * @throws V5ApiException on protocol-level errors
     * @throws V5CryptoException when the manifest body is malformed
     */
    fun getManifest(): List<V5ManifestEntry> {
        val root = getJson("rows")
        // type-confused "rows" value: contained as V5CryptoException, never a cast error
        val rows = root["rows"]?.let { it as? JsonArray ?: throw V5CryptoException("rows: manifest rows is not an array") }
            ?: return emptyList()
        return rows.mapNotNull { element ->
            try {
                val obj = element.jsonObject
                val id = obj["id"]?.jsonPrimitive?.contentOrNull ?: return@mapNotNull null
                if (!isValidRowId(id)) {
                    logger.warning("manifest: skipping row with invalid id")
                    return@mapNotNull null
                }
                val ver = obj["ver"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null
                val ep = obj["ep"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null
                V5ManifestEntry(id, ver, ep)
            } catch (e: Exception) {
                logger.warning("manifest: skipping unreadable entry")
                null
            }
        }
    }

    /**
     * §9 GET /rows/{id}: full envelope.
     *
     * @return the envelope, or `null` when the row does not exist
     * (authenticated 404 with "not_found" body)
     * @throws V5ApiException on other protocol-level errors
     * @throws V5CryptoException when the row body is malformed
     */
    fun getRow(id: String): V5Envelope? {
        require(isValidRowId(id)) { "invalid row id" }

        val response = execute("rows/$id")
        response.use {
            val body = it.body?.string() ?: ""
            when (val error = mapError(it, body)) {
                null -> {
                    val root = parseObjectBody(body, "row $id")
                    // type-confused fields are rejected as V5CryptoException, never cast errors
                    val ver = (root["ver"] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
                        ?: throw V5CryptoException("row $id: missing or invalid ver")
                    val ep = (root["ep"] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
                        ?: throw V5CryptoException("row $id: missing or invalid ep")
                    val nonce = V5Crypto.decodeBase64OrThrow(
                        (root["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                            ?: throw V5CryptoException("row $id: missing nonce"),
                        "row $id: invalid nonce"
                    )
                    val ct = V5Crypto.decodeBase64OrThrow(
                        (root["ct"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                            ?: throw V5CryptoException("row $id: missing ct"),
                        "row $id: invalid ct"
                    )
                    if (nonce.size != V5Crypto.NONCE_LEN)
                        throw V5CryptoException("row $id: nonce must be ${V5Crypto.NONCE_LEN} bytes")
                    if (ct.size > ROW_CT_MAX)
                        throw V5CryptoException("row $id: ct exceeds ROW_CT_MAX")
                    return V5Envelope(id, ver, ep, nonce, ct)
                }
                is V5ApiException ->
                    if (error.kind == ErrorKind.NOT_FOUND)
                        return null
                    else
                        throw error
            }
        }
    }


    // helpers

    /** §6: ids are ASCII, 1..64 chars, charset [a-z0-9:-]. */
    private fun isValidRowId(id: String) =
        id.length in 1..64 && id.all { c -> c in 'a'..'z' || c in '0'..'9' || c == ':' || c == '-' }

    private fun getJson(path: String): JsonObject {
        val response = execute(path)
        response.use {
            val body = it.body?.string() ?: ""
            when (val error = mapError(it, body)) {
                null -> return parseObjectBody(body, path)
                is V5ApiException -> throw error
            }
        }
    }

    /**
     * Parses a successful (2xx) response body as a JSON object. Malformed
     * bodies (invalid JSON, or valid JSON of another shape) are contained as
     * [V5CryptoException] instead of escaping as serialization exceptions.
     */
    private fun parseObjectBody(body: String, what: String): JsonObject {
        val element = try {
            lenientJson.parseToJsonElement(body)
        } catch (e: SerializationException) {
            throw V5CryptoException("$what: response is not valid JSON")
        }
        return element as? JsonObject ?: throw V5CryptoException("$what: response is not a JSON object")
    }

    private fun execute(path: String): Response {
        val url = baseUrl.newBuilder()
            .addPathSegments(path)
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $bearerHex")   // §4
            .get()
            .build()
        logger.fine("GET $url")
        return httpClient.newCall(request).execute()
    }

    /**
     * §5 error policy:
     *  - empty 404 = unauthenticated (silent drop; do not confuse with the
     *    authenticated 404 that carries {"error":"not_found"}),
     *  - 400 {"error":"stale_epoch"} = refetch /config and retry,
     *  - 429 = rate limit, treat as backoff, never a failure,
     *  - unspecified fields are ignored.
     */
    private fun mapError(response: Response, body: String): V5ApiException? {
        if (response.isSuccessful)
            return null

        val errorField = try {
            if (body.isNotBlank())
                lenientJson.parseToJsonElement(body).jsonObject["error"]?.jsonPrimitive?.contentOrNull
            else
                null
        } catch (e: Exception) {
            null
        }

        val kind = when (response.code) {
            400 -> if (errorField == "stale_epoch") ErrorKind.STALE_EPOCH else ErrorKind.BAD_REQUEST
            403 -> ErrorKind.FORBIDDEN
            404 -> if (body.isEmpty()) ErrorKind.UNAUTHENTICATED else ErrorKind.NOT_FOUND
            429 -> ErrorKind.RATE_LIMITED
            in 500..599 -> ErrorKind.SERVER
            else -> ErrorKind.SERVER
        }
        val retryAfter = response.header("Retry-After")
        return V5ApiException(
            kind,
            response.code,
            "HTTP ${response.code}" +
                (errorField?.let { ": $it" } ?: "") +
                (retryAfter?.let { " (Retry-After $it)" } ?: "")
        )
    }

    companion object {
        /** §2 ROW_CT_MAX: 64 KiB including the tag. */
        const val ROW_CT_MAX = 65536

        /** §17: protocol version implemented by this client. */
        const val PROTOCOL_VERSION = "5.1"
    }

}
