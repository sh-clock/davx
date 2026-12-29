/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.mockk.every
import io.mockk.mockk
import org.junit.Test
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Unit tests for the pure parts of the clock-v5 calendar import (§12 and the
 * §9a reader obligations). The HTTP layer is faked with a mocked [V5Client];
 * the composite [CalendarImport.pullFromInvite] flow (which builds its own
 * [V5Client] against a mocked HTTP layer) is covered in [PullFromInviteTest].
 */
class CalendarImportTest {

    private val homeTz = ZoneId.of("Europe/Vienna")
    private val today = LocalDate.of(2026, 6, 15)

    private val aes1 = ByteArray(V5Crypto.MASTER_KEY_LEN) { (it + 1).toByte() }
    private val keys = V5Crypto.V5Keys(aes1)

    /** §12 wire format of a bucket id for [day]. */
    private fun bucketId(day: LocalDate) = "cal:" + day.format(DateTimeFormatter.ofPattern("yyyyMMdd"))

    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, pt: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(V5Crypto.TAG_LEN * 8, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(pt)
    }

    /** Encrypts [payload] exactly like a writer would (§6): K_data, rowAad(id, ver, ep). */
    private fun envelope(
        id: String,
        payload: String,
        ver: Long = 1,
        ep: Long = 1,
        key: ByteArray = keys.kData
    ): V5Client.V5Envelope {
        val nonce = ByteArray(V5Crypto.NONCE_LEN) { (it + 3).toByte() }
        val ct = aesGcmEncrypt(key, nonce, V5Crypto.rowAad(id, ver, ep), payload.toByteArray(Charsets.UTF_8))
        return V5Client.V5Envelope(id, ver, ep, nonce, ct)
    }

    private fun eventJson(id: String, date: String, hh: Int, mm: Int, title: String? = null, priority: Int? = null) =
        buildString {
            append("""{"id":"$id","date":"$date","hh":$hh,"mm":$mm""")
            if (title != null) append(""","title":"$title"""")
            if (priority != null) append(""","priority":$priority""")
            append("}")
        }

    private fun payload(vararg events: String) = """{"events":[${events.joinToString(",")}]}"""

    /** Mock client serving [rows]; records the ids passed to getRow in call order. */
    private fun clientOf(manifest: List<V5Client.V5ManifestEntry>, vararg rows: V5Client.V5Envelope): Pair<V5Client, MutableList<String>> {
        val requestedIds = mutableListOf<String>()
        val rowsById = rows.associateBy { it.id }
        val client = mockk<V5Client>()
        every { client.getManifest() } returns manifest
        every { client.getRow(any()) } answers {
            val id = firstArg<String>()
            requestedIds += id
            rowsById[id]
        }
        return client to requestedIds
    }

    private fun manifestEntry(id: String, ver: Long = 1) = V5Client.V5ManifestEntry(id, ver, 1)


    @Test
    fun `pulls exactly the 23 live buckets cal today-1 to today+21`() {
        // rows and manifest cover today-2 .. today+22 so both window edges are observable
        val days = (-2L..22L).map { today.plusDays(it) }
        val rows = days.map { day ->
            envelope(bucketId(day), payload(eventJson("d:${day.dayOfMonth}", day.toString(), 8, 0, "event")))
        }.toTypedArray()
        val manifest = days.map { manifestEntry(bucketId(it)) }
        val (client, requested) = clientOf(manifest, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        // §12: window is [today-1 .. today+21], in order; today-2 and today+22 are not fetched
        requested shouldBe (-1L..21L).map { bucketId(today.plusDays(it)) }
        result.buckets shouldBe 23
        result.events.map { it.date } shouldBe (-1L..21L).map { today.plusDays(it) }
        result.warnings shouldBe emptyList()
    }

    @Test
    fun `uses today in the home time zone when no explicit date is given`() {
        // window boundaries computed around the call so the test is stable across midnight
        val before = LocalDate.now(homeTz)
        val days = (-3L..24L).map { before.plusDays(it) }
        val rows = days.map { day -> envelope(bucketId(day), payload()) }.toTypedArray()
        val manifest = days.map { manifestEntry(bucketId(it)) }
        val (client, requested) = clientOf(manifest, *rows)

        CalendarImport().pullCalendarWindow(client, keys, homeTz)

        val after = LocalDate.now(homeTz)
        val allowedIds = mutableSetOf<String>()
        var day = before.minusDays(1)
        val last = after.plusDays(21)
        while (!day.isAfter(last)) {
            allowedIds += bucketId(day)
            day = day.plusDays(1)
        }
        requested.size shouldBe 23
        requested.toSet().size shouldBe 23
        requested.all { it in allowedIds } shouldBe true
    }

    @Test
    fun `skips days that are not in the manifest`() {
        // §9a R2: the manifest is the live set
        val day1 = today.minusDays(1)
        val day2 = today.plusDays(21)
        val rows = arrayOf(
            envelope(bucketId(day1), payload(eventJson("d:1", day1.toString(), 10, 0))),
            envelope(bucketId(day2), payload(eventJson("d:2", day2.toString(), 11, 0)))
        )
        val manifest = listOf(manifestEntry(bucketId(day1)), manifestEntry(bucketId(day2)))
        val (client, requested) = clientOf(manifest, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        requested shouldBe listOf(bucketId(day1), bucketId(day2))
        result.buckets shouldBe 2
        result.events.map { it.id } shouldBe listOf("d:1", "d:2")
        result.warnings shouldBe emptyList()
    }

    @Test
    fun `maps bucket payloads and skips malformed event rows`() {
        val payload = payload(
            // valid t:-prefixed event comes first to also check result sorting
            eventJson("t:22222222-2222-2222-2222-222222222222", today.toString(), 23, 59),
            eventJson("d:11111111-1111-1111-1111-111111111111", today.toString(), 9, 30, "coffee", 1),
            eventJson("x:bad-ownership-prefix", today.toString(), 1, 0),     // no d:/t: prefix
            """{"date":"$today","hh":1,"mm":0}""",                           // missing id
            eventJson("d:3", "not-a-date", 1, 0),                            // bad date
            eventJson("d:4", today.toString(), 24, 0),                       // hh out of range
            eventJson("d:5", today.toString(), 1, 60),                       // mm out of range
            "\"not-an-object\"",                                             // element is not an object
            """{"id":"d:6","date":"$today","mm":0}"""                        // missing hh
        )
        val rows = arrayOf(envelope(bucketId(today), payload))
        val (client, _) = clientOf(rows.map { manifestEntry(it.id) }, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.buckets shouldBe 1
        result.events.size shouldBe 2
        // sorted by date, then hh:mm
        result.events.map { it.id } shouldBe listOf("d:11111111-1111-1111-1111-111111111111", "t:22222222-2222-2222-2222-222222222222")
        // §12 defaults: title "", priority 255
        val defaulted = result.events[1]
        defaulted.title shouldBe ""
        defaulted.priority shouldBe 255
        // 7 malformed rows skipped, each surfaced as a warning
        result.warnings.size shouldBe 7
        result.warnings.all { it.contains("skipped") } shouldBe true
    }

    @Test
    fun `skips buckets with unparseable payloads`() {
        val day1 = today
        val day2 = today.plusDays(1)
        val rows = arrayOf(
            envelope(bucketId(day1), "not a JSON object {"),
            envelope(bucketId(day2), """{"nope":1}""")
        )
        val (client, _) = clientOf(rows.map { manifestEntry(it.id) }, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.buckets shouldBe 2
        result.events shouldBe emptyList()
        result.warnings.size shouldBe 2
        result.warnings[0] shouldContain "not a JSON object"
        result.warnings[1] shouldContain "no events array"
    }

    @Test
    fun `skips buckets whose events value is not an array`() {
        // §12: the payload is GCM-authenticated, so this is writer-bug territory —
        // the reader degrades honestly: skip the bucket with a warning (same
        // containment as bad rows), never abort the whole import (it used to
        // throw from the jsonArray cast)
        val day1 = today.plusDays(1)
        val day2 = today.plusDays(2)
        val day3 = today.plusDays(3)
        val rows = arrayOf(
            envelope(bucketId(day1), """{"events":{"a":1}}"""),
            envelope(bucketId(day2), """{"events":"nope"}"""),
            envelope(bucketId(day3), payload(eventJson("d:ok", day3.toString(), 7, 0, "kept")))
        )
        val (client, _) = clientOf(rows.map { manifestEntry(it.id) }, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.buckets shouldBe 3                          // all three decrypted
        result.events.map { it.id } shouldBe listOf("d:ok")
        result.warnings.size shouldBe 2
        result.warnings.all { it.contains("not an array") } shouldBe true
    }

    @Test
    fun `surfaces a warning when a bucket exceeds the 16 event cap`() {
        val events = (1..17).map { eventJson("d:$it", today.toString(), it - 1, 0) }
        val rows = arrayOf(envelope(bucketId(today), payload(*events.toTypedArray())))
        val (client, _) = clientOf(rows.map { manifestEntry(it.id) }, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.events.size shouldBe 17
        result.warnings.size shouldBe 1
        result.warnings[0] shouldContain "exceed"
    }

    @Test
    fun `re-fetches once when the envelope ver is below the manifest ver`() {
        // §9a R1: stale envelope on first fetch, fresh on the re-fetch
        val id = bucketId(today)
        val client = mockk<V5Client>()
        every { client.getManifest() } returns listOf(manifestEntry(id, ver = 5))
        var fetches = 0
        every { client.getRow(any()) } answers {
            fetches++
            if (fetches == 1)
                envelope(id, payload(eventJson("d:fresh", today.toString(), 8, 0)), ver = 4)
            else
                envelope(id, payload(eventJson("d:fresh", today.toString(), 8, 0)), ver = 5)
        }

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        fetches shouldBe 2
        result.buckets shouldBe 1
        result.events.map { it.id } shouldBe listOf("d:fresh")
        result.warnings shouldBe emptyList()
    }

    @Test
    fun `skips rows that stay stale after the re-fetch`() {
        val id = bucketId(today)
        val client = mockk<V5Client>()
        every { client.getManifest() } returns listOf(manifestEntry(id, ver = 5))
        every { client.getRow(any()) } answers {
            envelope(id, payload(), ver = 4)
        }

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.buckets shouldBe 0
        result.events shouldBe emptyList()
        result.warnings.size shouldBe 1
        result.warnings[0] shouldContain "stale"
    }

    @Test
    fun `keeps rows that fail to decrypt out of the import`() {
        // §9a R3: e.g. row written under a newer epoch; must be skipped, not fatal
        val goodDay = today.plusDays(2)
        val rows = arrayOf(
            envelope(bucketId(today), payload(eventJson("d:encrypted", today.toString(), 8, 0)), key = ByteArray(32) { (it + 99).toByte() }),
            envelope(bucketId(goodDay), payload(eventJson("d:ok", goodDay.toString(), 8, 0)))
        )
        val (client, _) = clientOf(rows.map { manifestEntry(it.id) }, *rows)

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        result.buckets shouldBe 1
        result.events.map { it.id } shouldBe listOf("d:ok")
        result.warnings.size shouldBe 1
        result.warnings[0] shouldContain "could not decrypt"
    }

    @Test
    fun `surfaces a warning when a manifest row is missing on fetch`() {
        val id = bucketId(today)
        val (client, requested) = clientOf(listOf(manifestEntry(id)))   // manifest, but no row

        val result = CalendarImport().pullCalendarWindow(client, keys, homeTz, today)

        requested shouldBe listOf(id)
        result.buckets shouldBe 0
        result.warnings.size shouldBe 1
        result.warnings[0] shouldContain "not_found"
    }

}
