/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.unmockkConstructor
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody

/**
 * Mock HTTP layer for [V5Client] tests: [V5Client] builds its own OkHttpClient,
 * so the HTTP layer is faked with mockkConstructor. Each request is routed by
 * path and answered with a canned [Result] (real [Response] object, so the
 * client's `use`/body handling runs for real).
 *
 * Usage: [route] in the test, [unmock] in `@After`.
 */
class V5HttpFake {

    /** Recorded requests as (path, Authorization header) pairs, in call order. */
    val requests = mutableListOf<Pair<String, String?>>()

    /** A canned HTTP response. */
    class Result(val code: Int, val body: String, val headers: Map<String, String> = emptyMap())

    /** Routes every GET by [responder]; records path and Authorization header. */
    fun route(responder: (path: String) -> Result) {
        mockkConstructor(OkHttpClient::class)
        every { anyConstructed<OkHttpClient>().newCall(any()) } answers {
            val request = firstArg<Request>()
            requests += request.url.encodedPath to request.header("Authorization")
            val result = responder(request.url.encodedPath)
            val response = Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(result.code)
                .message("HTTP ${result.code}")
                .apply { result.headers.forEach { (name, value) -> header(name, value) } }
                .body(result.body.toResponseBody("application/json".toMediaType()))
                .build()
            mockk<Call> {
                every { execute() } returns response
            }
        }
    }

    fun unmock() =
        unmockkConstructor(OkHttpClient::class)

}
