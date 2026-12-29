/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.clockv5

import at.bitfire.davdroid.network.lenientJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.logging.Logger

/**
 * Read-only import of clock-v5 calendar buckets (protocol specification 5.1 §12).
 *
 * Pulls the 23 live buckets [today-1 .. today+21] (today computed in the user's
 * fixed HOME time zone), decrypts them with K_data and maps the events to a plain
 * list. Implements the reader obligations of §9a:
 *  - R1 ver floor on ingest (manifest ver is checked first, envelope ver on
 *    arrival; a server serving stale data is detectably inconsistent and its
 *    rows are not imported),
 *  - R2 the manifest is the live set (only bucket ids present in the manifest
 *    are fetched),
 *  - R3 rows that fail to decrypt during a re-encryption window are kept out,
 *    never purged by guesswork (surfaced as warnings here),
 *  - R4 config clear fields are shape-validated before use.
 *
 * v1 surface: the mapped events are surfaced to the caller (debug settings
 * action with a preview); they are NOT written to the Android CalendarProvider,
 * because DAVx5's calendar storage is bound to sync accounts and creating
 * events outside a sync cycle would fight the sync engine.
 */
class CalendarImport(
    private val logger: Logger = Logger.getLogger(CalendarImport::class.java.name)
) {

    /** A decrypted calendar event, §12 payload. */
    class V5Event(
        /** "d:{uuid}" or "t:{uuid}" – ownership prefix of the writing app */
        val id: String,
        val date: LocalDate,
        val hh: Int,
        val mm: Int,
        val title: String,
        /** 0 = highest */
        val priority: Int
    )

    class ImportResult(
        /** number of decrypted buckets */
        val buckets: Int,
        val events: List<V5Event>,
        val warnings: List<String>
    )


    /**
     * Full unlock-and-pull flow for a phone invite (§8.6): parse the invite,
     * derive the keys (password or passwordless path, AUTH_UI cross-check,
     * >= 40 character password gate), GET /config with the derived bearer,
     * compare the config ep to the invite ep, then pull the calendar window.
     *
     * @throws V5CryptoException on invite/unlock/config problems
     * @throws V5Client.V5ApiException on protocol-level errors
     */
    fun pullFromInvite(inviteJson: String, password: String?, baseUrl: HttpUrl, homeTz: ZoneId): ImportResult {
        val invite = V5Crypto.V5Invite.parse(inviteJson)
        val keys = invite.unlock(password)

        val client = V5Client(baseUrl, keys.authUiHex)

        // §8.6: ep compared to the invite's ep; mismatch = invite stale, re-issue
        val config = client.getConfig()
        if (config.ep != invite.ep)
            throw V5CryptoException("invite is stale (server epoch ${config.ep}, invite epoch ${invite.ep}) – re-issue the invite")

        return pullCalendarWindow(client, keys, homeTz)
    }

    /**
     * Pulls the calendar window [today-1 .. today+21] (§12) in [homeTz] and
     * returns all decrypted events.
     */
    fun pullCalendarWindow(
        client: V5Client,
        keys: V5Crypto.V5Keys,
        homeTz: ZoneId,
        today: LocalDate = LocalDate.now(homeTz)
    ): ImportResult {
        // §12: sliding window of 23 live buckets, "today" in the home time zone
        val window = List(23) { today.plusDays(it.toLong() - 1) }

        // §9a R2: the manifest is the live set
        val manifest = client.getManifest().associateBy { it.id }

        val events = mutableListOf<V5Event>()
        val warnings = mutableListOf<String>()
        var buckets = 0

        for (day in window) {
            val id = "cal:" + BUCKET_DATE.format(day)
            val entry = manifest[id] ?: continue      // no bucket for this day

            // §9a R1: check the envelope ver against the manifest ver on arrival
            var envelope = client.getRow(id)
            if (envelope == null) {
                warnings.add("$id: in manifest, but row fetch returned not_found")
                continue
            }
            if (envelope.ver < entry.ver) {
                // stale/rolled-back envelope: drop + re-fetch once
                logger.warning("$id: envelope ver ${envelope.ver} < manifest ver ${entry.ver}, re-fetching once")
                envelope = client.getRow(id)
                if (envelope == null || envelope.ver < entry.ver) {
                    warnings.add("$id: server serves stale data (ver ${envelope?.ver} < manifest ${entry.ver}), skipped")
                    continue
                }
            }

            // §6: decrypt with K_data, AAD = u8(len(id)) || id || u32be(ver) || u32be(ep)
            val plaintext = V5Crypto.decryptAesGcm(
                keys.kData,
                envelope.nonce,
                V5Crypto.rowAad(id, envelope.ver, envelope.ep),
                envelope.ct
            )
            if (plaintext == null) {
                // §9a R3: e.g. re-encryption window after an epoch move – keep out, never purge
                warnings.add("$id: could not decrypt (envelope epoch ${envelope.ep}, server epoch not usable for this row)")
                continue
            }

            buckets++
            events += parseBucket(id, plaintext.toString(Charsets.UTF_8), warnings)
        }

        logger.info("clock-v5 import: $buckets bucket(s), ${events.size} event(s), ${warnings.size} warning(s)")
        return ImportResult(
            buckets,
            events.sortedWith(compareBy({ it.date }, { it.hh }, { it.mm }, { it.id })),
            warnings
        )
    }


    // helpers

    /**
     * Parses a decrypted bucket payload (§12): { "events": [ ... ] }.
     *
     * §12 payloads are GCM-authenticated, so a malformed payload is writer-bug
     * territory — but the reader degrades honestly: a bucket whose "events"
     * value is not an array is skipped with a warning (same containment as
     * bad rows), never aborting the whole import.
     */
    private fun parseBucket(bucketId: String, json: String, warnings: MutableList<String>): List<V5Event> {
        val root = try {
            lenientJson.parseToJsonElement(json).jsonObject
        } catch (e: Exception) {
            warnings.add("$bucketId: payload is not a JSON object, skipped")
            return emptyList()
        }
        val arr = root["events"] as? JsonArray ?: run {
            warnings.add(
                if (root.containsKey("events"))
                    "$bucketId: events is not an array, bucket skipped"
                else
                    "$bucketId: no events array"
            )
            return emptyList()
        }

        val events = mutableListOf<V5Event>()
        for ((idx, element) in arr.withIndex()) {
            try {
                val obj = element.jsonObject
                val id = obj["id"]?.jsonPrimitive?.content
                    ?: throw IllegalArgumentException("missing id")
                // §12: ownership prefix d: (DAVx5 fork) or t: (trudido fork), immutable
                if (!(id.startsWith("d:") || id.startsWith("t:")))
                    throw IllegalArgumentException("id has no ownership prefix")

                val dateStr = obj["date"]?.jsonPrimitive?.content
                    ?: throw IllegalArgumentException("missing date")
                val date = LocalDate.parse(dateStr)

                val hh = obj["hh"]?.jsonPrimitive?.intOrNull
                    ?: throw IllegalArgumentException("missing hh")
                val mm = obj["mm"]?.jsonPrimitive?.intOrNull
                    ?: throw IllegalArgumentException("missing mm")
                if (hh !in 0..23 || mm !in 0..59)
                    throw IllegalArgumentException("time out of range")

                val title = obj["title"]?.jsonPrimitive?.contentOrNull ?: ""
                val priority = (obj["priority"]?.jsonPrimitive?.intOrNull ?: 255).coerceIn(0, 255)

                events += V5Event(id, date, hh, mm, title, priority)
            } catch (e: Exception) {
                warnings.add("$bucketId: event $idx skipped (${e.message})")
            }
        }

        // §12 capacity is a client convention of the writers; surface violations
        if (events.size > BUCKET_MAX_EVENTS)
            warnings.add("$bucketId: ${events.size} events exceed the ${BUCKET_MAX_EVENTS}/day cap")

        return events
    }

    companion object {
        /** §12: [today-1 .. today+21], 23 buckets */
        const val BUCKET_BACK_DAYS = 1L
        const val BUCKET_AHEAD_DAYS = 21L

        /** §12/§16: <= 16 events per bucket-day (writer convention) */
        const val BUCKET_MAX_EVENTS = 16

        private val BUCKET_DATE = DateTimeFormatter.ofPattern("yyyyMMdd")
    }

}
