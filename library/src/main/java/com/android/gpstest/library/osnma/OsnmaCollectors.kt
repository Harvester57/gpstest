/*
 * Copyright (C) 2026 The GPSTest contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.gpstest.library.osnma

/**
 * Stores the OSNMA field of every page received, by satellite and subframe, so that the HKROOT and
 * MACK messages can be used even when some pages are missing.
 *
 * Each page carries 8 HKROOT bits and 32 MACK bits (ICD section 2). Instead of waiting for all 15
 * pages of a subframe, the engine uses whatever parts of the messages have arrived: the DSM bytes
 * of any satellite, the TESLA key from the pages of any satellite (all transmit the same key in a
 * subframe) and each tag as soon as its own pages are there. Everything assembled this way is
 * still verified cryptographically, so mixing up parts can only make a check fail.
 */
internal class PageStore(private val depthSubframes: Int = 13) {

    companion object {
        /**
         * How long after its end a subframe still counts as in progress (see [inProgress]):
         * pages of different satellites arrive a few seconds apart at most, so a last page
         * delivered later than this is taken as missing
         */
        const val ENDED_ALLOWANCE_SECONDS = 10
    }

    class SubframePages(val svn: Int, val gstSubframe: Gst) {
        val hkroot = ByteArray(SubframeLayout.HKROOT_BYTES)
        val mack = ByteArray(SubframeLayout.MACK_BYTES)
        /** Bit i set if page i of the subframe was received */
        var mask = 0
        val complete: Boolean get() = mask == SubframeLayout.ALL_PAGES
        fun has(page: Int) = mask and (1 shl page) != 0

        /** True if all pages carrying MACK bits [start, start + length) were received */
        fun hasMackBits(start: Int, length: Int): Boolean {
            if (length <= 0) return true
            for (page in start / 32..(start + length - 1) / 32) if (!has(page)) return false
            return true
        }
    }

    private val bySubframe = LinkedHashMap<Gst, HashMap<Int, SubframePages>>()

    /** Pages that arrived but couldn't be used, per subframe and satellite (bit per page) */
    private val unusable = HashMap<Gst, HashMap<Int, Int>>()

    /** NMA header (HKROOT byte 0) per subframe; the same for all satellites */
    private val headers = HashMap<Gst, Int>()

    private var first: Gst? = null

    /** (Satellite, subframe) pairs with OSNMA data, not counting the first, partial subframe */
    var started = 0L
        private set

    /** Pairs completed (all 15 pages), all subframes */
    var completed = 0L
        private set

    /** Pairs completed in the first subframe */
    var firstCompleted = 0L
        private set

    /**
     * Pairs counted in [started] that aren't complete yet and whose remaining pages may still
     * arrive, so they aren't missing pages (yet): the ones of a subframe that hasn't ended at
     * least [ENDED_ALLOWANCE_SECONDS] before [now].
     *
     * [now] is the newest page time reached by at least two satellites (OsnmaEngine.confirmedTime),
     * from any page, also pages without OSNMA data, which are never stored here: going by the
     * newest stored subframe instead, pairs could stay in progress forever while only such pages
     * arrive. Two satellites, so that one misplaced page can't end subframes early. The allowance covers last pages that
     * arrive after another satellite's first page of the next subframe. Pairs of the first,
     * partial subframe aren't in [started], so they aren't counted here either.
     */
    fun inProgress(now: Gst?): Long {
        val first = first ?: return 0
        var count = 0L
        for ((subframe, satellites) in bySubframe) {
            if (subframe == first) continue
            val ended = subframe.addSubframes(1).addSeconds(ENDED_ALLOWANCE_SECONDS)
            if (now == null || now < ended) count += satellites.values.count { !it.complete }
        }
        return count
    }

    class Stored(val pages: SubframePages, val page: Int, val newlyComplete: Boolean)

    /** A page of [svn] arrived around [gst] but couldn't be used (see [view]) */
    fun markUnusable(svn: Int, gst: Gst) {
        val subframe = gst.subframe()
        val map = unusable.getOrPut(subframe) { HashMap() }
        map[svn] = (map[svn] ?: 0) or (1 shl SubframeLayout.pageOf(gst))
        prune(subframe)
    }

    fun store(svn: Int, gst: Gst, osnma: ByteArray): Stored {
        val subframe = gst.subframe()
        val page = SubframeLayout.pageOf(gst)
        if (first == null) first = subframe
        val map = bySubframe.getOrPut(subframe) { HashMap() }
        val pages = map.getOrPut(svn) {
            if (subframe != first) started++
            SubframePages(svn, subframe)
        }
        val wasComplete = pages.complete
        pages.hkroot[page] = osnma[0]
        System.arraycopy(osnma, 1, pages.mack, page * 4, 4)
        pages.mask = pages.mask or (1 shl page)
        if (page == 0) headers[subframe] = osnma[0].toInt() and 0xFF
        val newlyComplete = !wasComplete && pages.complete
        if (newlyComplete) {
            completed++
            if (subframe == first) firstCompleted++
        }
        prune(subframe)
        return Stored(pages, page, newlyComplete)
    }

    private fun prune(latest: Gst) {
        val oldest = latest.addSubframes(-depthSubframes)
        val it = bySubframe.keys.iterator()
        while (it.hasNext()) {
            val k = it.next()
            if (k < oldest) {
                it.remove()
                headers.remove(k)
            }
        }
        unusable.keys.removeAll { it < oldest }
    }

    fun get(svn: Int, gstSubframe: Gst): SubframePages? = bySubframe[gstSubframe]?.get(svn)

    /**
     * The pages received in the subframe of [now], per satellite sending OSNMA in it or in the
     * previous one (so a satellite doesn't vanish while the first pages of a subframe are still
     * to come). For a satellite that wasn't received in the previous subframe, the pages before
     * its first one in this subframe are before tracking, not missing.
     */
    fun view(now: Gst): SubframePageView {
        val subframe = now.subframe()
        val current = bySubframe[subframe]
        val previous = bySubframe[subframe.addSubframes(-1)]
        val currentUnusable = unusable[subframe]
        val svns = ((current?.keys ?: emptySet()) + (previous?.keys ?: emptySet()) +
                (currentUnusable?.keys ?: emptySet())).sorted()
        return SubframePageView(
            subframe = subframe,
            currentPage = SubframeLayout.pageOf(now),
            satellites = svns.map { svn ->
                val mask = current?.get(svn)?.mask ?: 0
                val trackedFrom = when {
                    previous?.containsKey(svn) == true -> 0
                    mask == 0 -> SubframeLayout.PAGES
                    else -> Integer.numberOfTrailingZeros(mask)
                }
                // A page that arrived, even unusable, means the satellite was being received
                val unusableMask = currentUnusable?.get(svn) ?: 0
                val from = if (unusableMask != 0) {
                    minOf(trackedFrom, Integer.numberOfTrailingZeros(unusableMask))
                } else {
                    trackedFrom
                }
                SatellitePageView(svn, mask, from, unusableMask)
            }
        )
    }

    fun subframe(gstSubframe: Gst): Collection<SubframePages> =
        bySubframe[gstSubframe]?.values ?: emptyList()

    fun header(gstSubframe: Gst): NmaHeader? = headers[gstSubframe]?.let { NmaHeader(it) }

    /** Distinct NMA headers seen recently, newest first */
    fun recentHeaders(): List<NmaHeader> =
        headers.entries
            .sortedByDescending { it.key }
            .map { it.value }
            .distinct()
            .map { NmaHeader(it) }

    fun clear() {
        bySubframe.clear()
        headers.clear()
        unusable.clear()
    }
}

internal object SubframeLayout {
    const val PAGES = 15
    const val HKROOT_BYTES = 15
    const val MACK_BYTES = 60
    const val ALL_PAGES = (1 shl PAGES) - 1

    /** Page (0-14) of the page starting at [gst] within its subframe */
    fun pageOf(gst: Gst): Int = (gst.tow / 2) % PAGES
}

/**
 * Collects DSM-KROOT and DSM-PKR messages byte by byte (ICD section 3.2). All satellites broadcast
 * the same DSMs, so each byte of a DSM block needs to be received only once, from any satellite and
 * any repetition. A block's ID comes from the DSM header (HKROOT byte 1, page 1), so the bytes of a
 * satellite's subframe are only used once its page 1 has been received.
 */
internal class DsmAssembler {

    private var nextGeneration = 1L

    private class Entry(val generation: Long) {
        val blocks = arrayOfNulls<ByteArray>(MAX_BLOCKS)
        val masks = IntArray(MAX_BLOCKS)
        /** Bytes restored from an earlier session and not received again since */
        val restoredMasks = IntArray(MAX_BLOCKS)
        /** Bytes filed under an inferred DSM header and not confirmed since */
        val inferredMasks = IntArray(MAX_BLOCKS)
        var firstSeenSubframe: Gst? = null
        var lastProcessed: ByteArray? = null
        var lastProcessedPaddingMask: Int = 0
        var verifiedSigned: ByteArray? = null
        /** Canonical trailing padding bytes (`sigEnd until totalBytes`) for a verified KROOT */
        var verifiedPadding: ByteArray? = null
    }

    private val entries = HashMap<Int, Entry>()

    class Completed(
        val id: Int,
        val isPkr: Boolean,
        val data: ByteArray,
        val receivedPaddingMask: Int = -1,
        val hasMissingPadding: Boolean = false,
        val generation: Long = 0L
    )

    /**
     * Removes unverified DSM entries whose age exceeds the Receiver Guidelines timeout
     * (1 h for DSM-KROOT, 13 h for DSM-PKR). Restored entries without a start time are stamped
     * with [latestSubframe] so abandoned entries still expire.
     */
    fun expireStale(latestSubframe: Gst): Int {
        var removed = 0
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val (dsmId, entry) = it.next()
            if (entry.verifiedSigned != null) continue
            val firstSeen = entry.firstSeenSubframe
            if (firstSeen == null) {
                entry.firstSeenSubframe = latestSubframe
                continue
            }
            val limit = if (dsmId >= 12) PKR_EXPIRY_SECONDS else KROOT_EXPIRY_SECONDS
            if (latestSubframe.totalSeconds - firstSeen.totalSeconds > limit) {
                it.remove()
                removed++
            }
        }
        return removed
    }

    /** Writes byte [index] (0-12) of block [blockId] of DSM [dsmId] */
    fun write(
        dsmId: Int,
        blockId: Int,
        index: Int,
        value: Byte,
        subframe: Gst? = null,
        inferred: Boolean = false,
        krootPaddingSkip: Boolean = false,
        onLatePaddingMismatch: (() -> Unit)? = null
    ): Completed? {
        if (subframe != null) expireStale(subframe)
        val entry = entries.getOrPut(dsmId) { Entry(nextGeneration++) }
        if (entry.firstSeenSubframe == null && subframe != null) {
            entry.firstSeenSubframe = subframe
        }
        val bit = 1 shl index
        val verified = entry.verifiedSigned
        if (inferred && verified != null) {
            return null
        }
        // Both live-confirmed and restored bytes are protected against unconfirmed inferred writes
        val protected = (entry.masks[blockId] and bit) != 0 &&
            (entry.inferredMasks[blockId] and bit) == 0
        if (inferred && protected) {
            return completed(dsmId, entry, krootPaddingSkip)
        }
        val block = entry.blocks[blockId]
            ?: ByteArray(BLOCK_BYTES).also { entry.blocks[blockId] = it }
        val pos = blockId * BLOCK_BYTES + index
        if (verified != null && pos < verified.size &&
            verified[pos] != value
        ) {
            entry.verifiedSigned = null
            entry.verifiedPadding = null
            entry.lastProcessed = null
            entry.lastProcessedPaddingMask = 0
            entry.firstSeenSubframe = subframe
        } else if (verified != null && pos >= verified.size) {
            val expectedPad = entry.verifiedPadding
            val padIdx = pos - verified.size
            if (expectedPad != null && padIdx in expectedPad.indices &&
                expectedPad[padIdx] != value
            ) {
                // Late trailing padding byte arrived after early verification and does not match
                // the canonical ICD Eq. 7 padding: report mismatch without corrupting stored bytes
                // or invalidating the already ECDSA-verified prefix.
                onLatePaddingMismatch?.invoke()
                return null
            }
        }
        block[index] = value
        entry.masks[blockId] = entry.masks[blockId] or bit
        if (inferred) {
            entry.inferredMasks[blockId] = entry.inferredMasks[blockId] or bit
        } else {
            entry.inferredMasks[blockId] = entry.inferredMasks[blockId] and bit.inv()
            entry.restoredMasks[blockId] = entry.restoredMasks[blockId] and bit.inv()
        }
        return completed(dsmId, entry, krootPaddingSkip)
    }

    /** Re-checks whether [dsmId] is complete (e.g. after evicting inferred trailing padding) */
    fun recheck(dsmId: Int, krootPaddingSkip: Boolean): Completed? {
        val entry = entries[dsmId] ?: return null
        return completed(dsmId, entry, krootPaddingSkip)
    }

    /** Clears the completion dedup cache so [recheck] or a future write can re-emit [dsmId] */
    fun clearLastProcessed(dsmId: Int, generation: Long? = null) {
        val entry = entries[dsmId] ?: return
        if (generation != null && entry.generation != generation) return
        entry.lastProcessed = null
        entry.lastProcessedPaddingMask = 0
    }

    private fun hasPrefix(entry: Entry, prefix: ByteArray): Boolean {
        if (prefix.size > MAX_BLOCKS * BLOCK_BYTES) return false
        for (pos in prefix.indices) {
            val b = pos / BLOCK_BYTES
            val idx = pos % BLOCK_BYTES
            if ((entry.masks[b] and (1 shl idx)) == 0) return false
            if (entry.blocks[b]!![idx] != prefix[pos]) return false
        }
        return true
    }

    private fun ownsEntry(
        entry: Entry,
        generation: Long?,
        expectedPrefix: ByteArray?
    ): Boolean {
        if (generation != null && entry.generation != generation) return false
        if (expectedPrefix != null && !hasPrefix(entry, expectedPrefix)) return false
        return true
    }

    private fun completed(dsmId: Int, entry: Entry, krootPaddingSkip: Boolean): Completed? {
        if (entry.masks[0] and 1 == 0) return null
        val isPkr = dsmId >= 12
        val n = blockCount(dsmId, entry) ?: return null
        val totalBytes = n * BLOCK_BYTES
        val sigEnd = if (!isPkr && krootPaddingSkip && entry.masks[0] == FULL_BLOCK) {
            DsmKroot.signatureEndByte(entry.blocks[0]!!) ?: totalBytes
        } else {
            totalBytes
        }
        for (pos in 0 until sigEnd) {
            if ((entry.masks[pos / BLOCK_BYTES] and (1 shl (pos % BLOCK_BYTES))) == 0) return null
        }
        val verified = entry.verifiedSigned
        if (verified != null && verified.size <= sigEnd && hasPrefix(entry, verified)) {
            return null
        }
        val data = ByteArray(totalBytes)
        for (b in 0 until n) {
            val mask = entry.masks[b]
            if (mask == 0) continue
            val block = entry.blocks[b]!!
            if (mask == FULL_BLOCK) {
                System.arraycopy(block, 0, data, b * BLOCK_BYTES, BLOCK_BYTES)
            } else {
                for (i in 0 until BLOCK_BYTES) {
                    if ((mask and (1 shl i)) != 0) {
                        data[b * BLOCK_BYTES + i] = block[i]
                    }
                }
            }
        }
        val receivedPaddingMask: Int
        val hasMissingPadding: Boolean
        if (!isPkr && sigEnd < totalBytes) {
            val paddingLen = totalBytes - sigEnd
            var padMask = 0
            for (i in 0 until paddingLen) {
                val pos = sigEnd + i
                if ((entry.masks[pos / BLOCK_BYTES] and (1 shl (pos % BLOCK_BYTES))) != 0) {
                    padMask = padMask or (1 shl i)
                }
            }
            val fullPadMask = (1 shl paddingLen) - 1
            receivedPaddingMask = padMask
            hasMissingPadding = padMask != fullPadMask
        } else {
            receivedPaddingMask = -1
            hasMissingPadding = false
        }
        if (entry.lastProcessed?.contentEquals(data) == true &&
            entry.lastProcessedPaddingMask == receivedPaddingMask
        ) {
            return null
        }
        entry.lastProcessed = data
        entry.lastProcessedPaddingMask = receivedPaddingMask
        return Completed(
            id = dsmId,
            isPkr = isPkr,
            data = data,
            receivedPaddingMask = receivedPaddingMask,
            hasMissingPadding = hasMissingPadding,
            generation = entry.generation
        )
    }

    /**
     * Records the verified signed prefix so arriving trailing padding does not re-trigger, and
     * clears inferred flags on the cryptographically verified bytes. When [expectedPadding] is
     * provided (DSM-KROOT canonical padding), trailing padding bytes arriving later are checked
     * against it in [write]. Does nothing if the entry was replaced (different [generation]) or
     * its assembled bytes no longer match [signedBytes].
     */
    fun markVerified(
        dsmId: Int,
        signedBytes: ByteArray,
        generation: Long? = null,
        expectedPadding: ByteArray? = null
    ): Boolean {
        val entry = entries[dsmId] ?: return false
        if (!ownsEntry(entry, generation, signedBytes)) return false
        entry.verifiedSigned = signedBytes.copyOf()
        entry.verifiedPadding = expectedPadding?.copyOf()
        for (pos in signedBytes.indices) {
            val b = pos / BLOCK_BYTES
            val bit = 1 shl (pos % BLOCK_BYTES)
            entry.inferredMasks[b] = entry.inferredMasks[b] and bit.inv()
        }
        return true
    }

    /**
     * Removes all bytes filed under an inferred DSM header, returning how many bytes were dropped.
     * When [generation] or [expectedPrefix] is supplied, skips eviction if the entry no longer
     * belongs to that snapshot.
     */
    fun dropInferred(
        dsmId: Int,
        generation: Long? = null,
        expectedPrefix: ByteArray? = null
    ): Int {
        val entry = entries[dsmId] ?: return 0
        if (!ownsEntry(entry, generation, expectedPrefix)) return 0
        var evicted = 0
        for (b in 0 until MAX_BLOCKS) {
            val toDrop = entry.masks[b] and entry.inferredMasks[b]
            if (toDrop != 0) {
                evicted += Integer.bitCount(toDrop)
                entry.masks[b] = entry.masks[b] and toDrop.inv()
            }
            entry.inferredMasks[b] = 0
        }
        if (evicted > 0) {
            if (entry.masks.all { it == 0 }) {
                entries.remove(dsmId)
                return evicted
            }
            entry.lastProcessed = null
            entry.lastProcessedPaddingMask = 0
            entry.verifiedSigned = null
            entry.verifiedPadding = null
        }
        return evicted
    }

    /** Known total block count of [dsmId] from block 0, or null if not yet known */
    fun knownBlockCount(dsmId: Int): Int? = entries[dsmId]?.let { blockCount(dsmId, it) }

    /** Fraction of the blocks of [dsmId] received, for display; null if unknown */
    fun progress(dsmId: Int): Pair<Int, Int>? {
        val entry = entries[dsmId] ?: return null
        val full = entry.masks.count { it == FULL_BLOCK }
        return full to (blockCount(dsmId, entry) ?: 0)
    }

    /**
     * Number of blocks of the DSM from the NB field in block 0, or null if block 0's first byte
     * wasn't received yet or NB is a reserved value (DSM-KROOT: 1-8, DSM-PKR: 7-10, plus 6)
     */
    private fun blockCount(dsmId: Int, entry: Entry): Int? {
        if (entry.masks[0] and 1 == 0) return null
        val nb = (entry.blocks[0]!![0].toInt() ushr 4) and 0xF
        val valid = if (dsmId >= 12) nb in 7..10 else nb in 1..8
        return if (valid) nb + 6 else null
    }

    /**
     * How much of each block of DSM [dsmId] was received (0 to 1), by block position, and whether
     * the number of blocks is known (from block 0); until then [assumedBlocks] are assumed. Null
     * if nothing of it was received.
     */
    fun blockFill(dsmId: Int, assumedBlocks: Int): Pair<List<Float>, Boolean>? {
        val entry = entries[dsmId] ?: return null
        val total = progress(dsmId)?.second?.takeIf { it > 0 }
        val received = (0 until MAX_BLOCKS).filter { entry.masks[it] != 0 }
        val count = total ?: maxOf(assumedBlocks, (received.maxOrNull() ?: -1) + 1)
        val fill = (0 until count).map { Integer.bitCount(entry.masks[it]) / BLOCK_BYTES.toFloat() }
        return fill to (total != null)
    }

    fun clear() = entries.clear()

    /**
     * Called when the assembled DSM [dsmId] failed verification: drops the bytes restored from an
     * earlier session that haven't been received again, since they may be outdated. Bytes
     * received in this session are kept; wrong ones get overwritten as pages keep coming.
     * When [generation] or [expectedPrefix] is supplied, does nothing if the entry no longer
     * belongs to that snapshot.
     */
    fun dropRestored(
        dsmId: Int,
        generation: Long? = null,
        expectedPrefix: ByteArray? = null
    ) {
        val entry = entries[dsmId] ?: return
        if (!ownsEntry(entry, generation, expectedPrefix)) return
        for (b in 0 until MAX_BLOCKS) {
            entry.masks[b] = entry.masks[b] and entry.restoredMasks[b].inv()
            entry.restoredMasks[b] = 0
        }
        if (entry.masks.all { it == 0 }) {
            entries.remove(dsmId)
            return
        }
        entry.lastProcessed = null
        entry.lastProcessedPaddingMask = 0
        entry.verifiedSigned = null
        entry.verifiedPadding = null
    }

    /**
     * Collected bytes as text, to continue collecting in a later session. Format: entries
     * separated by ';', each "dsmId[@wn.tow]:blockId=maskHex/bytesHex,..." where the optional
     * `@wn.tow` records [Entry.firstSeenSubframe] so 1 h (KROOT) / 13 h (PKR) expiry persists
     * across restarts. Excludes unverified inferred bytes so they are not persisted across
     * sessions.
     */
    fun export(): String = entries.entries.sortedBy { it.key }.mapNotNull { (id, e) ->
        val blocks = (0 until MAX_BLOCKS).mapNotNull { b ->
            val exportMask = e.masks[b] and e.inferredMasks[b].inv()
            if (exportMask == 0) {
                null
            } else {
                val bytes = e.blocks[b]!!.copyOf()
                for (i in 0 until BLOCK_BYTES) {
                    if ((exportMask and (1 shl i)) == 0) bytes[i] = 0
                }
                "$b=${Integer.toHexString(exportMask)}/${Bits.toHex(bytes)}"
            }
        }.joinToString(",")
        if (blocks.isEmpty()) {
            null
        } else {
            val header = e.firstSeenSubframe?.let { "$id@${it.wn}.${it.tow}" } ?: "$id"
            "$header:$blocks"
        }
    }.joinToString(";")

    /** Restores bytes saved with [export]; invalid text is ignored */
    fun import(text: String) {
        try {
            for (part in text.split(';')) {
                if (part.isBlank()) continue
                val header = part.substringBefore(':')
                val id = header.substringBefore('@').toInt()
                if (id !in 0 until MAX_BLOCKS) continue
                val entry = Entry(nextGeneration++)
                if ('@' in header) {
                    val gstParts = header.substringAfter('@').split('.')
                    require(gstParts.size == 2)
                    val wn = gstParts[0].toInt()
                    val tow = gstParts[1].toInt()
                    require(wn >= 0 && tow in 0 until Gst.SECS_IN_WEEK)
                    entry.firstSeenSubframe = Gst(wn, tow)
                }
                var importedAny = false
                for (block in part.substringAfter(':').split(',')) {
                    if (block.isBlank()) continue
                    val blockId = block.substringBefore('=').toInt()
                    val mask = block.substringAfter('=').substringBefore('/').toInt(16)
                    val bytes = Bits.fromHex(block.substringAfter('/'))
                    if (blockId !in 0 until MAX_BLOCKS || bytes.size != BLOCK_BYTES) continue
                    entry.blocks[blockId] = bytes
                    entry.masks[blockId] = mask and FULL_BLOCK
                    entry.restoredMasks[blockId] = mask and FULL_BLOCK
                    importedAny = true
                }
                if (importedAny) entries[id] = entry
            }
        } catch (e: Exception) {
            entries.clear()
        }
    }

    companion object {
        const val MAX_BLOCKS = 16
        const val BLOCK_BYTES = 13
        private const val FULL_BLOCK = (1 shl BLOCK_BYTES) - 1
        const val KROOT_EXPIRY_SECONDS = 3600L
        const val PKR_EXPIRY_SECONDS = 13 * 3600L
        const val MIN_KROOT_BLOCKS = 7
        const val MIN_PKR_BLOCKS = 13

        /** Block a satellite sends after [blockId], or null if it cannot be determined */
        fun blockAfter(blockId: Int, numBlocks: Int?, isPkr: Boolean): Int? {
            if (numBlocks == null) {
                val minBlocks = if (isPkr) MIN_PKR_BLOCKS else MIN_KROOT_BLOCKS
                return if (blockId in 0 until minBlocks - 1) blockId + 1 else null
            }
            if (blockId !in 0 until numBlocks) return null
            return if (blockId == numBlocks - 1) 0 else blockId + 1
        }

        /** Block a satellite sent before [blockId], or null if it cannot be determined */
        fun blockBefore(blockId: Int, numBlocks: Int?): Int? {
            if (numBlocks != null && blockId !in 0 until numBlocks) return null
            if (blockId > 0) return blockId - 1
            if (blockId == 0) return numBlocks?.let { it - 1 }
            return null
        }
    }
}

/** Navigation data authenticated by one of the ADKDs, assembled for a given subframe */
internal class NavData(
    val bits: ByteArray,
    val lengthBits: Int,
    val maxAge: Int,
    val forwardLinked: Boolean = false
)

/**
 * Stores the I/NAV words received from each satellite so that the navigation data authenticated
 * by a tag (data as of the subframe before the tag) can be rebuilt later.
 *
 * When [iodGrouping] is enabled (default), CED words (word types 1 to 4) are grouped by their
 * 10-bit IODnav, word type 5 is linked by subframe (using only its 67-bit authenticated slice and
 * supporting order-independent same-subframe arrival), and forward linking operates on the
 * IOD-grouped block once the same IODnav was observed at or before the authenticated subframe:
 * any completing CED word arriving in the tag's subframe before the Receiver Guidelines
 * synchronization deadline may complete the block (in nominal E1-B scheduling this forward-links
 * WT 2/4 at slots 0-1 since WT 5 at slot 12 ends at +27 s, while also allowing an earlier-slot
 * WT 5 if received before the deadline). When [iodGrouping] is false ([OsnmaConfig.BASELINE]),
 * legacy ungrouped per-word-type storage is used.
 */
internal class NavDataStore(
    private val depthSubframes: Int = 30,
    private val iodGrouping: Boolean = true
) {

    private class Entry(val subframe: Gst, val word: ByteArray, val direct: Boolean = true)

    private class KeptWt5(
        val subframe: Gst,
        val gst: Gst,
        val slice: ByteArray,
        val direct: Boolean
    )

    private sealed class Wt5Undo(val wasDeferred: Boolean) {
        class InitialAttach(
            val block: CedBlock,
            val prevLastUpdatedGst: Gst,
            val addedGst: Gst?,
            wasDeferred: Boolean
        ) : Wt5Undo(wasDeferred)

        class SameSliceRefresh(
            val block: CedBlock,
            val prevDirect: Boolean,
            val addedSubframe: Boolean,
            val prevLastUpdatedGst: Gst,
            val addedGst: Gst?,
            wasDeferred: Boolean
        ) : Wt5Undo(wasDeferred)

        class Fork(
            val parent: CedBlock,
            val forked: CedBlock,
            val removedSubframes: Array<List<Gst>>,
            val prevParentLastUpdatedSubframe: Gst,
            val prevParentLastUpdatedGst: Gst,
            wasDeferred: Boolean
        ) : Wt5Undo(wasDeferred)
    }

    private class CedBlock(
        val iod: Int,
        var firstSubframe: Gst,
        var lastUpdatedSubframe: Gst,
        var lastUpdatedGst: Gst,
        var forkedAtSubframe: Gst? = null
    ) {
        // Indices 1..5 hold authenticated slices per CED_PARTS
        val slices = arrayOfNulls<ByteArray>(6)
        val directFlags = BooleanArray(6)
        // Sorted unique subframes where each word type was received in this block
        val wordSubframes = Array(6) { ArrayDeque<Gst>() }
        // Earliest page-end GST recorded for WT 5 per subframe in wordSubframes[5]
        val wt5Gsts = HashMap<Gst, Gst>()
        // Page GST when the current slices[t] value was fixed
        val wordFixedGst = arrayOfNulls<Gst>(6)
        var gstCompleted: Gst? = null

        fun recordWt5Gst(subframe: Gst, gst: Gst) {
            val prev = wt5Gsts[subframe]
            wt5Gsts[subframe] = if (prev == null) gst else earlierByPageEnd(prev, gst)
        }

        val isComplete: Boolean
            get() = slices[1] != null && slices[2] != null && slices[3] != null &&
                slices[4] != null && slices[5] != null

        fun recomputeGstCompleted() {
            if (!isComplete) {
                gstCompleted = null
                return
            }
            var latest = wordFixedGst[1]!!
            var latestEnd = effectivePageEnd(latest)
            for (t in 2..5) {
                val g = wordFixedGst[t]!!
                val gEnd = effectivePageEnd(g)
                if (gEnd > latestEnd || (gEnd == latestEnd && g > latest)) {
                    latest = g
                    latestEnd = gEnd
                }
            }
            gstCompleted = latest
        }

        fun recordWordSubframe(type: Int, subframe: Gst) {
            val deque = wordSubframes[type]
            if (deque.isEmpty() || deque.last() < subframe) {
                deque.addLast(subframe)
                return
            }
            if (deque.last() == subframe) return
            for (i in deque.indices) {
                val existing = deque[i]
                if (existing == subframe) return
                if (existing > subframe) {
                    deque.add(i, subframe)
                    return
                }
            }
        }

        fun latestWordSubframeAtOrBefore(type: Int, subframe: Gst): Gst? =
            wordSubframes[type].lastOrNull { it <= subframe }

        fun latestIodSubframeAtOrBefore(subframe: Gst): Gst? {
            var latest: Gst? = null
            for (t in 1..4) {
                val sf = latestWordSubframeAtOrBefore(t, subframe)
                if (sf != null && (latest == null || sf > latest)) latest = sf
            }
            return latest
        }

        fun allWordsReceivedAtOrBefore(subframe: Gst): Boolean {
            for (t in 1..5) {
                val first = wordSubframes[t].firstOrNull() ?: return false
                if (first > subframe) return false
            }
            return true
        }

        fun assembleBits(): ByteArray {
            val out = ByteArray((CED_BITS + 7) / 8)
            for (p in CED_PARTS) {
                Bits.copy(slices[p.type]!!, 0, out, p.to, p.length)
            }
            return out
        }
    }

    // Legacy (and ADKD 4 timing) store: svn -> word type -> receptions, oldest first
    private val words = HashMap<Int, HashMap<Int, ArrayDeque<Entry>>>()

    // IOD-grouped CED store
    private val cedBlocks = HashMap<Int, MutableList<CedBlock>>()
    private val keptWt5 = HashMap<Int, KeptWt5>()
    // svn -> subframe -> unique IODnav (0..1023) or AMBIGUOUS_IOD (-1)
    private val subframeIods = HashMap<Int, HashMap<Gst, Int>>()
    // svn -> subframe -> latest directly received WT 1..4 10-bit IODnav
    private val directCedIods = HashMap<Int, HashMap<Gst, Int>>()
    // svn -> word type (1..5) -> latest subframe ever accepted for that type
    private val latestTypeSubframes = HashMap<Int, Array<Gst?>>()
    // svn -> subframe -> LIFO undo log for WT 5 attachments/forks in that subframe
    private val subframeWt5Undos = HashMap<Int, HashMap<Gst, MutableList<Wt5Undo>>>()
    private val latestSubframeBySvn = HashMap<Int, Gst>()

    /** Number of buffered WT 5 words linked by a later same-subframe WT 1..4 */
    var wt5DeferredLinks: Int = 0
        private set

    /**
     * Feeds an I/NAV [word] received from satellite [svn] at [gst] (exact page GST or subframe
     * start). Pass [direct] = false for indirectly recovered words (e.g. Reed-Solomon CED), which
     * cannot overwrite directly received words or older subframes.
     *
     * @return true if the word was stored or buffered, false if ignored or rejected
     */
    fun feed(svn: Int, gst: Gst, word: ByteArray, direct: Boolean = true): Boolean {
        val type = Bits.readInt(word, 0, 6)
        if (type !in STORED_TYPES) return false
        val subframe = gst.subframe()
        if (!iodGrouping || type in TIMING_TYPES) {
            return feedLegacyWord(svn, subframe, type, word, direct)
        }
        return if (type in 1..4) {
            feedIodWord(svn, subframe, gst, type, word, direct)
        } else {
            feedWt5(svn, subframe, gst, word, direct)
        }
    }

    /**
     * Returns the 10-bit IODnav of the latest directly received CED word (WT 1..4) in [subframe],
     * or null if no direct CED word has been stored for [svn] in [subframe].
     */
    fun directCedIod(svn: Int, subframe: Gst): Int? = directCedIods[svn]?.get(subframe)

    private fun feedLegacyWord(
        svn: Int,
        subframe: Gst,
        type: Int,
        word: ByteArray,
        direct: Boolean
    ): Boolean {
        if (!direct && type in 1..4 &&
            directCedIods[svn]?.get(subframe)?.let { it != Bits.readInt(word, 6, 10) } == true
        ) {
            return false
        }
        val list = words.getOrPut(svn) { HashMap() }.getOrPut(type) { ArrayDeque() }
        val last = list.lastOrNull()
        if (last != null) {
            if (!direct && subframe < last.subframe) return false
            if (last.subframe == subframe) {
                if (!direct && last.direct) return false
                list.removeLast()
            }
        }
        list.addLast(Entry(subframe, word.copyOf(), direct))
        if (direct && type in 1..4) {
            directCedIods.getOrPut(svn) { HashMap() }[subframe] = Bits.readInt(word, 6, 10)
        }
        val oldest = subframe.subtractSubframesClamped(depthSubframes)
        while (list.isNotEmpty() && list.first().subframe < oldest) list.removeFirst()
        if (type in 1..4) {
            directCedIods[svn]?.keys?.removeAll { it < oldest }
        }
        return true
    }

    private fun feedIodWord(
        svn: Int,
        subframe: Gst,
        gst: Gst,
        type: Int,
        word: ByteArray,
        direct: Boolean
    ): Boolean {
        latestSubframeBySvn[svn]?.let {
            if (subframe < it.subtractSubframesClamped(depthSubframes)) return false
        }
        val iod = Bits.readInt(word, 6, 10)
        if (!direct) {
            if (latestTypeSubframes[svn]?.get(type)?.let { subframe < it } == true) return false
            if (directCedIods[svn]?.get(subframe)?.let { it != iod } == true) return false
        }
        val part = CED_PART_BY_TYPE[type]!!
        val slice = Bits.slice(word, part.from, part.length)
        val blocks = cedBlocks.getOrPut(svn) { ArrayList() }
        val matched = findMatchingBlock(blocks, iod, subframe, gst, latestSubframeBySvn[svn])
        if (matched != null && !direct) {
            val lastTypeSf = matched.wordSubframes[type].lastOrNull()
            if (lastTypeSf != null && subframe < lastTypeSf) return false
            val existingSlice = matched.slices[type]
            if (existingSlice != null && matched.directFlags[type]) {
                if (!slice.contentEquals(existingSlice) ||
                    (lastTypeSf != null && subframe <= lastTypeSf)
                ) {
                    return false
                }
            }
        }
        val prevSlice = matched?.slices?.get(type)
        val shouldFork = matched != null &&
            prevSlice != null &&
            !prevSlice.contentEquals(slice) &&
            matched.firstSubframe < subframe &&
            matched.wordSubframes[type].any { it < subframe }

        if (!shouldFork &&
            matched != null &&
            prevSlice != null &&
            !prevSlice.contentEquals(slice) &&
            matched.wordSubframes[type].any { it > subframe }
        ) {
            return false
        }

        if (shouldFork) {
            val parent = matched
            val prevParentLastSf = parent.lastUpdatedSubframe
            val prevParentLastGst = parent.lastUpdatedGst
            var maxCopiedSf: Gst? = null
            val forked = CedBlock(
                iod = parent.iod,
                firstSubframe = subframe,
                lastUpdatedSubframe = subframe,
                lastUpdatedGst = gst,
                forkedAtSubframe = subframe
            )
            for (t in 1..5) {
                forked.slices[t] = parent.slices[t]
                forked.directFlags[t] = parent.directFlags[t]
                forked.wordFixedGst[t] = parent.wordFixedGst[t]
                for (sf in parent.wordSubframes[t]) {
                    forked.wordSubframes[t].addLast(sf)
                }
                val lastSf = forked.wordSubframes[t].lastOrNull()
                if (lastSf != null && (maxCopiedSf == null || lastSf > maxCopiedSf)) {
                    maxCopiedSf = lastSf
                }
            }
            for (sf in forked.wordSubframes[5]) {
                parent.wt5Gsts[sf]?.let { forked.wt5Gsts[sf] = it }
            }
            forked.slices[type] = slice
            forked.directFlags[type] = direct
            forked.wordFixedGst[type] = gst
            forked.recordWordSubframe(type, subframe)
            if (maxCopiedSf != null && maxCopiedSf > forked.lastUpdatedSubframe) {
                forked.lastUpdatedSubframe = maxCopiedSf
            }
            if (prevParentLastSf >= subframe && prevParentLastGst > forked.lastUpdatedGst) {
                forked.lastUpdatedGst = prevParentLastGst
            }
            if (forked.isComplete) forked.recomputeGstCompleted()
            rollbackBlockFrom(parent, subframe, maxWordType = 5)
            insertBlock(blocks, forked)
            propagateWt5UndosOnFork(svn, subframe, parent, forked)
            if (direct) {
                directCedIods.getOrPut(svn) { HashMap() }[subframe] = iod
            }
        } else {
            val block = matched ?: CedBlock(iod, subframe, subframe, gst).also {
                insertBlock(blocks, it)
            }
            val sliceChanged = prevSlice == null || !prevSlice.contentEquals(slice)
            if (sliceChanged) {
                block.slices[type] = slice
                block.wordFixedGst[type] = gst
            }
            if (direct) {
                block.directFlags[type] = true
                directCedIods.getOrPut(svn) { HashMap() }[subframe] = iod
            }
            block.recordWordSubframe(type, subframe)
            updateFirstSubframe(blocks, block, subframe)
            if (subframe > block.lastUpdatedSubframe) block.lastUpdatedSubframe = subframe
            if (gst > block.lastUpdatedGst) block.lastUpdatedGst = gst
            if (sliceChanged && block.isComplete) {
                block.recomputeGstCompleted()
            }
        }

        val sfIods = subframeIods.getOrPut(svn) { HashMap() }
        val prevIod = sfIods[subframe]
        val updatedIod = when {
            prevIod == null -> iod
            prevIod == iod -> iod
            else -> AMBIGUOUS_IOD
        }
        sfIods[subframe] = updatedIod
        if (prevIod != null && prevIod != AMBIGUOUS_IOD && updatedIod == AMBIGUOUS_IOD) {
            undoSubframeWt5(svn, subframe)
        }

        val kept = keptWt5[svn]
        if (kept != null) {
            when {
                kept.subframe == subframe -> {
                    keptWt5.remove(svn)
                    if (updatedIod == iod) {
                        val linkGst = laterByPageEnd(kept.gst, gst)
                        attachWt5(
                            svn, subframe, linkGst, kept.slice, kept.direct, iod, deferred = true
                        )
                    }
                }
                kept.subframe < subframe -> keptWt5.remove(svn)
            }
        }
        recordLatestTypeSubframe(svn, type, subframe)
        advanceAndPruneCed(svn, subframe)
        return true
    }

    private fun feedWt5(
        svn: Int,
        subframe: Gst,
        gst: Gst,
        word: ByteArray,
        direct: Boolean
    ): Boolean {
        latestSubframeBySvn[svn]?.let {
            if (subframe < it.subtractSubframesClamped(depthSubframes)) return false
        }
        if (!direct && latestTypeSubframes[svn]?.get(5)?.let { subframe < it } == true) {
            return false
        }
        val part = CED_PART_BY_TYPE[5]!!
        val slice = Bits.slice(word, part.from, part.length)
        val sfIod = subframeIods[svn]?.get(subframe)
        if (sfIod == null) {
            val existing = keptWt5[svn]
            if (existing != null) {
                if (subframe < existing.subframe) return false
                if (subframe == existing.subframe) {
                    if (!direct && existing.direct) return false
                    if (existing.slice.contentEquals(slice)) {
                        keptWt5[svn] = KeptWt5(
                            subframe = subframe,
                            gst = earlierByPageEnd(existing.gst, gst),
                            slice = existing.slice,
                            direct = existing.direct || direct
                        )
                        recordLatestTypeSubframe(svn, 5, subframe)
                        advanceAndPruneCed(svn, subframe)
                        return true
                    }
                }
            }
            keptWt5[svn] = KeptWt5(subframe, gst, slice, direct)
            recordLatestTypeSubframe(svn, 5, subframe)
            advanceAndPruneCed(svn, subframe)
            return true
        }
        if (sfIod == AMBIGUOUS_IOD) {
            advanceAndPruneCed(svn, subframe)
            return false
        }
        val linked = attachWt5(svn, subframe, gst, slice, direct, sfIod, deferred = false)
        if (linked) recordLatestTypeSubframe(svn, 5, subframe)
        advanceAndPruneCed(svn, subframe)
        return linked
    }

    private fun attachWt5(
        svn: Int,
        subframe: Gst,
        gst: Gst,
        slice: ByteArray,
        direct: Boolean,
        iod: Int,
        deferred: Boolean = false
    ): Boolean {
        val blocks = cedBlocks[svn] ?: return false
        var b: CedBlock? = null
        for (i in blocks.size - 1 downTo 0) {
            val candidate = blocks[i]
            if (candidate.iod == iod &&
                candidate.firstSubframe <= subframe &&
                withinIodWrap(gst, candidate.lastUpdatedGst)
            ) {
                b = candidate
                break
            }
        }
        if (b == null) return false
        val existing = b.slices[5]
        val lastWt5Sf = b.wordSubframes[5].lastOrNull()
        if (existing == null) {
            val prevLastUpdatedGst = b.lastUpdatedGst
            b.slices[5] = slice
            b.directFlags[5] = direct
            b.wordFixedGst[5] = gst
            b.recordWordSubframe(5, subframe)
            b.recordWt5Gst(subframe, gst)
            updateFirstSubframe(blocks, b, subframe)
            if (subframe > b.lastUpdatedSubframe) b.lastUpdatedSubframe = subframe
            val bumpedGst = if (gst > prevLastUpdatedGst) {
                b.lastUpdatedGst = gst
                gst
            } else {
                null
            }
            if (b.isComplete) b.recomputeGstCompleted()
            recordWt5Undo(
                svn,
                subframe,
                Wt5Undo.InitialAttach(b, prevLastUpdatedGst, bumpedGst, deferred)
            )
            if (deferred) wt5DeferredLinks++
            return true
        }
        if (existing.contentEquals(slice)) {
            if (!direct) {
                if (lastWt5Sf != null && subframe < lastWt5Sf) return false
                if (b.directFlags[5] && lastWt5Sf != null && subframe <= lastWt5Sf) return false
            }
            val prevDirect = b.directFlags[5]
            val prevSize = b.wordSubframes[5].size
            val prevLastUpdatedGst = b.lastUpdatedGst
            if (direct) b.directFlags[5] = true
            b.recordWordSubframe(5, subframe)
            b.recordWt5Gst(subframe, gst)
            val addedSubframe = b.wordSubframes[5].size > prevSize
            updateFirstSubframe(blocks, b, subframe)
            if (subframe > b.lastUpdatedSubframe) b.lastUpdatedSubframe = subframe
            val bumpedGst = if (gst > prevLastUpdatedGst) {
                b.lastUpdatedGst = gst
                gst
            } else {
                null
            }
            recordWt5Undo(
                svn,
                subframe,
                Wt5Undo.SameSliceRefresh(
                    block = b,
                    prevDirect = prevDirect,
                    addedSubframe = addedSubframe,
                    prevLastUpdatedGst = prevLastUpdatedGst,
                    addedGst = bumpedGst,
                    wasDeferred = deferred
                )
            )
            if (deferred) wt5DeferredLinks++
            return true
        }
        // WT 5 authenticated 67-bit slice changed under the same IODnav: fork a new block
        if (!direct) {
            if (b.directFlags[5]) return false
            if (lastWt5Sf != null && subframe < lastWt5Sf) return false
        }
        val prevParentLastSf = b.lastUpdatedSubframe
        val prevParentLastGst = b.lastUpdatedGst
        var maxCopiedSf: Gst? = null
        val forked = CedBlock(
            iod = b.iod,
            firstSubframe = subframe,
            lastUpdatedSubframe = subframe,
            lastUpdatedGst = gst,
            forkedAtSubframe = subframe
        )
        for (t in 1..4) {
            forked.slices[t] = b.slices[t]
            forked.directFlags[t] = b.directFlags[t]
            forked.wordFixedGst[t] = b.wordFixedGst[t]
            for (sf in b.wordSubframes[t]) {
                forked.wordSubframes[t].addLast(sf)
            }
            val lastSf = forked.wordSubframes[t].lastOrNull()
            if (lastSf != null && (maxCopiedSf == null || lastSf > maxCopiedSf)) {
                maxCopiedSf = lastSf
            }
        }
        forked.slices[5] = slice
        forked.directFlags[5] = direct
        forked.wordFixedGst[5] = gst
        forked.wordSubframes[5].addLast(subframe)
        forked.recordWt5Gst(subframe, gst)
        if (maxCopiedSf != null && maxCopiedSf > forked.lastUpdatedSubframe) {
            forked.lastUpdatedSubframe = maxCopiedSf
        }
        if (prevParentLastSf >= subframe && prevParentLastGst > forked.lastUpdatedGst) {
            forked.lastUpdatedGst = prevParentLastGst
        }
        if (forked.isComplete) forked.recomputeGstCompleted()

        val removedSubframes = if (b.firstSubframe < subframe) {
            rollbackBlockFrom(b, subframe, maxWordType = 4)
        } else {
            Array(5) { emptyList() }
        }
        insertBlock(blocks, forked)
        recordWt5Undo(
            svn,
            subframe,
            Wt5Undo.Fork(
                parent = b,
                forked = forked,
                removedSubframes = removedSubframes,
                prevParentLastUpdatedSubframe = prevParentLastSf,
                prevParentLastUpdatedGst = prevParentLastGst,
                wasDeferred = deferred
            )
        )
        if (deferred) wt5DeferredLinks++
        return true
    }

    private fun rollbackBlockFrom(
        block: CedBlock,
        subframe: Gst,
        maxWordType: Int
    ): Array<List<Gst>> {
        val removed = Array<List<Gst>>(maxWordType + 1) { emptyList() }
        for (t in 1..maxWordType) {
            val deque = block.wordSubframes[t]
            var popped: MutableList<Gst>? = null
            while (deque.isNotEmpty() && deque.last() >= subframe) {
                if (popped == null) popped = ArrayList()
                val removedSf = deque.removeLast()
                if (t == 5) block.wt5Gsts.remove(removedSf)
                popped.add(removedSf)
            }
            if (popped != null) removed[t] = popped
        }
        var maxSf: Gst? = null
        for (t in 1..5) {
            val lastSf = block.wordSubframes[t].lastOrNull()
            if (lastSf != null && (maxSf == null || lastSf > maxSf)) {
                maxSf = lastSf
            }
        }
        block.lastUpdatedSubframe = maxSf ?: subframe.subtractSubframesClamped(1)
        val rollbackMaxGst = block.lastUpdatedSubframe.addSubframes(1).subtractSecondsClamped(1)
        if (block.lastUpdatedGst > rollbackMaxGst) {
            block.lastUpdatedGst = rollbackMaxGst
        }
        return removed
    }

    private fun recordLatestTypeSubframe(svn: Int, type: Int, subframe: Gst) {
        val arr = latestTypeSubframes.getOrPut(svn) { arrayOfNulls(6) }
        val prev = arr[type]
        if (prev == null || subframe > prev) {
            arr[type] = subframe
        }
    }

    private fun recordWt5Undo(svn: Int, subframe: Gst, undo: Wt5Undo) {
        subframeWt5Undos
            .getOrPut(svn) { HashMap() }
            .getOrPut(subframe) { ArrayList(2) }
            .add(undo)
    }

    private fun propagateWt5UndosOnFork(
        svn: Int,
        subframe: Gst,
        parent: CedBlock,
        forked: CedBlock
    ) {
        val existingUndos = subframeWt5Undos[svn]?.get(subframe) ?: return
        var hadInitialAttach = false
        var hadRefresh = false
        var earliestRefreshPrevDirect = false
        var anyRefreshAddedSubframe = false
        for (u in existingUndos) {
            when (u) {
                is Wt5Undo.InitialAttach -> if (u.block === parent) hadInitialAttach = true
                is Wt5Undo.SameSliceRefresh -> if (u.block === parent) {
                    if (!hadRefresh) {
                        hadRefresh = true
                        earliestRefreshPrevDirect = u.prevDirect
                    }
                    if (u.addedSubframe) anyRefreshAddedSubframe = true
                }
                is Wt5Undo.Fork -> Unit
            }
        }
        if (hadInitialAttach) {
            recordWt5Undo(
                svn,
                subframe,
                Wt5Undo.InitialAttach(
                    block = forked,
                    prevLastUpdatedGst = forked.lastUpdatedGst,
                    addedGst = null,
                    wasDeferred = false
                )
            )
        } else if (hadRefresh) {
            recordWt5Undo(
                svn,
                subframe,
                Wt5Undo.SameSliceRefresh(
                    block = forked,
                    prevDirect = earliestRefreshPrevDirect,
                    addedSubframe = anyRefreshAddedSubframe,
                    prevLastUpdatedGst = forked.lastUpdatedGst,
                    addedGst = null,
                    wasDeferred = false
                )
            )
        }
    }

    private fun undoSubframeWt5(svn: Int, subframe: Gst) {
        val undos = subframeWt5Undos[svn]?.remove(subframe) ?: return
        for (i in undos.size - 1 downTo 0) {
            val undo = undos[i]
            when (undo) {
                is Wt5Undo.InitialAttach -> {
                    val b = undo.block
                    b.wordSubframes[5].remove(subframe)
                    b.wt5Gsts.remove(subframe)
                    val remainingFirst = b.wordSubframes[5].firstOrNull()
                    if (remainingFirst == null) {
                        b.slices[5] = null
                        b.directFlags[5] = false
                        b.wordFixedGst[5] = null
                        b.gstCompleted = null
                    } else {
                        b.wordFixedGst[5] = b.wt5Gsts[remainingFirst] ?: remainingFirst
                        if (b.isComplete) b.recomputeGstCompleted()
                    }
                    if (undo.addedGst != null &&
                        b.lastUpdatedGst == undo.addedGst &&
                        undo.prevLastUpdatedGst < b.lastUpdatedGst
                    ) {
                        b.lastUpdatedGst = undo.prevLastUpdatedGst
                    }
                }
                is Wt5Undo.SameSliceRefresh -> {
                    val b = undo.block
                    if (b.wordSubframes[5].none { it > subframe }) {
                        b.directFlags[5] = undo.prevDirect
                    }
                    if (undo.addedSubframe) {
                        b.wordSubframes[5].remove(subframe)
                        b.wt5Gsts.remove(subframe)
                    }
                    if (undo.addedGst != null &&
                        b.lastUpdatedGst == undo.addedGst &&
                        undo.prevLastUpdatedGst < b.lastUpdatedGst
                    ) {
                        b.lastUpdatedGst = undo.prevLastUpdatedGst
                    }
                }
                is Wt5Undo.Fork -> {
                    val blocks = cedBlocks[svn]
                    val parent = undo.parent
                    val forked = undo.forked
                    val nextWt5Sf = forked.wordSubframes[5].firstOrNull { it > subframe }
                    if (nextWt5Sf == null) {
                        if (blocks != null) {
                            val idx = blocks.indexOfFirst { it === forked }
                            if (idx >= 0) blocks.removeAt(idx)
                        }
                        for (t in 1..4) {
                            for (sf in undo.removedSubframes[t]) {
                                parent.recordWordSubframe(t, sf)
                            }
                            val fSlice = forked.slices[t]
                            if (fSlice != null) {
                                val pSlice = parent.slices[t]
                                val transferSlice = pSlice == null ||
                                    (!pSlice.contentEquals(fSlice) &&
                                        parent.wordSubframes[t].none { it < subframe })
                                if (transferSlice) {
                                    parent.slices[t] = fSlice
                                    parent.directFlags[t] = forked.directFlags[t]
                                    parent.wordFixedGst[t] = forked.wordFixedGst[t]
                                    forked.wordFixedGst[t]?.let { fGst ->
                                        if (fGst > parent.lastUpdatedGst) {
                                            parent.lastUpdatedGst = fGst
                                        }
                                    }
                                    for (sf in forked.wordSubframes[t]) {
                                        parent.recordWordSubframe(t, sf)
                                    }
                                } else if (pSlice.contentEquals(fSlice)) {
                                    if (forked.directFlags[t]) parent.directFlags[t] = true
                                    for (sf in forked.wordSubframes[t]) {
                                        parent.recordWordSubframe(t, sf)
                                    }
                                }
                            }
                        }
                        if (undo.prevParentLastUpdatedSubframe > parent.lastUpdatedSubframe) {
                            parent.lastUpdatedSubframe = undo.prevParentLastUpdatedSubframe
                        }
                        if (undo.prevParentLastUpdatedGst > parent.lastUpdatedGst) {
                            parent.lastUpdatedGst = undo.prevParentLastUpdatedGst
                        }
                        for (t in 1..5) {
                            val lastSf = parent.wordSubframes[t].lastOrNull()
                            if (lastSf != null && lastSf > parent.lastUpdatedSubframe) {
                                parent.lastUpdatedSubframe = lastSf
                            }
                        }
                        if (parent.lastUpdatedSubframe > parent.lastUpdatedGst.subframe()) {
                            parent.lastUpdatedGst = parent.lastUpdatedSubframe
                        }
                        if (parent.isComplete) parent.recomputeGstCompleted()
                        if (blocks != null && blocks.none { it === parent }) {
                            insertBlock(blocks, parent)
                        }
                    } else {
                        forked.wordSubframes[5].remove(subframe)
                        forked.wt5Gsts.remove(subframe)
                        forked.wordFixedGst[5] = forked.wt5Gsts[nextWt5Sf] ?: nextWt5Sf
                        if (forked.isComplete) forked.recomputeGstCompleted()
                        forked.firstSubframe = nextWt5Sf
                        forked.forkedAtSubframe = nextWt5Sf
                        if (blocks != null) {
                            val idx = blocks.indexOfFirst { it === forked }
                            if (idx >= 0) {
                                blocks.removeAt(idx)
                                insertBlock(blocks, forked)
                            }
                        }
                        for (t in 1..4) {
                            for (sf in undo.removedSubframes[t]) {
                                if (sf < nextWt5Sf) parent.recordWordSubframe(t, sf)
                            }
                            val fSlice = forked.slices[t]
                            if (fSlice != null) {
                                val pSlice = parent.slices[t]
                                val transferSlice = pSlice == null ||
                                    (!pSlice.contentEquals(fSlice) &&
                                        parent.wordSubframes[t].none { it < subframe })
                                if (transferSlice) {
                                    parent.slices[t] = fSlice
                                    parent.directFlags[t] = forked.directFlags[t]
                                    parent.wordFixedGst[t] = forked.wordFixedGst[t]
                                    for (sf in forked.wordSubframes[t]) {
                                        if (sf < nextWt5Sf) parent.recordWordSubframe(t, sf)
                                    }
                                } else if (pSlice.contentEquals(fSlice)) {
                                    if (forked.directFlags[t] &&
                                        forked.wordSubframes[t].any {
                                            it >= subframe && it < nextWt5Sf
                                        }
                                    ) {
                                        parent.directFlags[t] = true
                                    }
                                    for (sf in forked.wordSubframes[t]) {
                                        if (sf < nextWt5Sf) parent.recordWordSubframe(t, sf)
                                    }
                                }
                            }
                        }
                        var maxSf: Gst? = null
                        for (t in 1..5) {
                            val lastSf = parent.wordSubframes[t].lastOrNull()
                            if (lastSf != null && (maxSf == null || lastSf > maxSf)) {
                                maxSf = lastSf
                            }
                        }
                        val maxAllowedSf = nextWt5Sf.subtractSubframesClamped(1)
                        val prevClampedSf = minOf(undo.prevParentLastUpdatedSubframe, maxAllowedSf)
                        var targetLastSf = maxOf(
                            minOf(parent.lastUpdatedSubframe, maxAllowedSf),
                            prevClampedSf
                        )
                        if (maxSf != null && maxSf > targetLastSf) {
                            targetLastSf = maxSf
                        }
                        parent.lastUpdatedSubframe = targetLastSf
                        val maxAllowedGst = parent.lastUpdatedSubframe
                            .addSubframes(1)
                            .subtractSecondsClamped(1)
                        var targetLastGst = maxOf(
                            parent.lastUpdatedGst,
                            undo.prevParentLastUpdatedGst
                        )
                        if (targetLastGst > maxAllowedGst) {
                            targetLastGst = maxAllowedGst
                        }
                        if (parent.lastUpdatedSubframe > targetLastGst.subframe()) {
                            targetLastGst = parent.lastUpdatedSubframe
                        }
                        parent.lastUpdatedGst = targetLastGst
                        if (parent.isComplete) parent.recomputeGstCompleted()
                        if (blocks != null && blocks.none { it === parent }) {
                            insertBlock(blocks, parent)
                        }
                    }
                }
            }
            if (undo.wasDeferred) wt5DeferredLinks--
        }
    }

    private fun findMatchingBlock(
        blocks: MutableList<CedBlock>,
        iod: Int,
        subframe: Gst,
        gst: Gst,
        latestSubframe: Gst?
    ): CedBlock? {
        if (blocks.isEmpty()) return null
        var active = blocks[0]
        for (i in 1 until blocks.size) {
            val b = blocks[i]
            if (b.lastUpdatedSubframe >= active.lastUpdatedSubframe) {
                active = b
            }
        }
        if (active.iod == iod &&
            active.firstSubframe <= subframe &&
            withinIodWrap(gst, active.lastUpdatedGst)
        ) {
            return active
        }
        if (latestSubframe != null && subframe <= latestSubframe) {
            for (i in blocks.size - 1 downTo 0) {
                val b = blocks[i]
                if (b.iod == iod &&
                    b.firstSubframe <= subframe &&
                    withinIodWrap(gst, b.lastUpdatedGst)
                ) {
                    return b
                }
            }
            for (b in blocks) {
                if (b.iod == iod && withinIodWrap(gst, b.lastUpdatedGst)) {
                    if (b.forkedAtSubframe == null &&
                        subframe < b.firstSubframe &&
                        blocks.none {
                            it !== b && it.iod != iod &&
                                it.firstSubframe > subframe && it.firstSubframe < b.firstSubframe
                        }
                    ) {
                        return b
                    }
                    break
                }
            }
        }
        return null
    }

    private fun updateFirstSubframe(blocks: MutableList<CedBlock>, block: CedBlock, subframe: Gst) {
        val floor = block.forkedAtSubframe
        val target = if (floor != null && subframe < floor) floor else subframe
        if (target < block.firstSubframe) {
            block.firstSubframe = target
            val idx = blocks.indexOfFirst { it === block }
            if (idx > 0 && blocks[idx - 1].firstSubframe > target) {
                blocks.removeAt(idx)
                insertBlock(blocks, block)
            }
        }
    }

    private fun insertBlock(blocks: MutableList<CedBlock>, block: CedBlock) {
        if (blocks.isEmpty() || blocks.last().firstSubframe <= block.firstSubframe) {
            blocks.add(block)
            return
        }
        var idx = blocks.size
        while (idx > 0 && blocks[idx - 1].firstSubframe > block.firstSubframe) {
            idx--
        }
        blocks.add(idx, block)
    }

    private fun advanceAndPruneCed(svn: Int, subframe: Gst) {
        val prev = latestSubframeBySvn[svn]
        val latest = if (prev == null || subframe > prev) {
            latestSubframeBySvn[svn] = subframe
            subframe
        } else {
            prev
        }
        val oldest = latest.subtractSubframesClamped(depthSubframes)
        cedBlocks[svn]?.let { blocks ->
            val it = blocks.iterator()
            while (it.hasNext()) {
                val b = it.next()
                if (b.lastUpdatedSubframe < oldest) {
                    it.remove()
                } else {
                    for (t in 1..5) {
                        val deque = b.wordSubframes[t]
                        while (deque.size > 1 && deque[1] <= oldest) {
                            val removedSf = deque.removeFirst()
                            if (t == 5) b.wt5Gsts.remove(removedSf)
                        }
                    }
                }
            }
        }
        keptWt5[svn]?.let { kept ->
            if (kept.subframe < oldest) keptWt5.remove(svn)
        }
        directCedIods[svn]?.keys?.removeAll { it < oldest }
        subframeIods[svn]?.keys?.removeAll { it < oldest }
        subframeWt5Undos[svn]?.keys?.removeAll { it < oldest }
    }

    private fun latest(svn: Int, type: Int, subframe: Gst): Entry? =
        words[svn]?.get(type)?.lastOrNull { it.subframe <= subframe }

    private fun assemble(
        svn: Int,
        subframe: Gst,
        parts: List<Part>,
        lengthBits: Int
    ): NavData? {
        val out = ByteArray((lengthBits + 7) / 8)
        var maxAge = 0
        for (p in parts) {
            val e = latest(svn, p.type, subframe) ?: return null
            Bits.copy(e.word, p.from, out, p.to, p.length)
            maxAge = maxOf(maxAge, subframe.subframesSince(e.subframe))
        }
        return NavData(out, lengthBits, maxAge)
    }

    private class Part(val type: Int, val from: Int, val to: Int, val length: Int)

    /** ADKD 0 / 12: ephemeris, clock and status from word types 1 to 5 (549 bits) */
    fun cedAndStatus(svn: Int, subframe: Gst): NavData? = if (iodGrouping) {
        cedAndStatus(svn, subframe, cop = null, forwardDeadline = null)
    } else {
        assemble(svn, subframe, CED_PARTS, CED_BITS)
    }

    /**
     * ADKD 0 / 12 lookup with deterministic IOD-grouped block selection and optional
     * Receiver-Guidelines-compliant forward IOD linking up to [forwardDeadline]. Forward linking
     * operates on the selected IOD-grouped block whenever its completion page ends at or before
     * [forwardDeadline]: in nominal E1-B this forward-links WT 2/4 at slots 0-1 (since WT 5 at
     * slot 12 ends at +27 s), while permitting an earlier-slot WT 5 arriving before the deadline.
     */
    fun cedAndStatus(svn: Int, gstNav: Gst, cop: Int?, forwardDeadline: Gst?): NavData? {
        if (!iodGrouping) {
            return assemble(svn, gstNav, CED_PARTS, CED_BITS)
        }
        val blocks = cedBlocks[svn] ?: return null
        var newestIodSf: Gst? = null
        var tied: MutableList<CedBlock>? = null
        for (b in blocks) {
            if (b.firstSubframe > gstNav) continue
            val iodSf = b.latestIodSubframeAtOrBefore(gstNav) ?: continue
            if (newestIodSf == null || iodSf > newestIodSf) {
                newestIodSf = iodSf
                tied = ArrayList<CedBlock>(2).apply { add(b) }
            } else if (iodSf == newestIodSf) {
                tied!!.add(b)
            }
        }
        if (newestIodSf == null || tied == null) return null

        var target: CedBlock? = null
        if (cop != null && cop >= 2 && newestIodSf == gstNav) {
            for (b in tied) {
                if (b.firstSubframe < gstNav &&
                    (target == null || b.firstSubframe >= target.firstSubframe)
                ) {
                    target = b
                }
            }
        }
        if (target == null) {
            for (b in tied) {
                if (target == null || b.firstSubframe >= target.firstSubframe) {
                    target = b
                }
            }
        }
        val selected = target ?: return null
        if (!selected.isComplete) return null
        val completed = selected.gstCompleted ?: return null

        val allInNav = selected.allWordsReceivedAtOrBefore(gstNav) && completed.subframe() <= gstNav
        return if (allInNav) {
            if (forwardDeadline != null && effectivePageEnd(completed) > forwardDeadline) {
                return null
            }
            val wt5Sf = selected.latestWordSubframeAtOrBefore(5, gstNav) ?: return null
            val maxAge = maxOf(
                gstNav.subframesSince(newestIodSf),
                gstNav.subframesSince(wt5Sf)
            )
            NavData(selected.assembleBits(), CED_BITS, maxAge, forwardLinked = false)
        } else {
            if (forwardDeadline == null || effectivePageEnd(completed) > forwardDeadline) {
                return null
            }
            val wt5Sf = selected.latestWordSubframeAtOrBefore(5, gstNav)
            val wt5Age = if (wt5Sf != null) gstNav.subframesSince(wt5Sf) else 0
            val maxAge = maxOf(gstNav.subframesSince(newestIodSf), wt5Age)
            NavData(selected.assembleBits(), CED_BITS, maxAge, forwardLinked = true)
        }
    }

    /** ADKD 4: timing parameters from word types 6 and 10 (141 bits) */
    fun timing(svn: Int, subframe: Gst): NavData? =
        assemble(svn, subframe, TIMING_PARTS, TIMING_BITS)

    fun clear() {
        words.clear()
        cedBlocks.clear()
        keptWt5.clear()
        subframeIods.clear()
        directCedIods.clear()
        latestTypeSubframes.clear()
        subframeWt5Undos.clear()
        latestSubframeBySvn.clear()
        wt5DeferredLinks = 0
    }

    companion object {
        const val CED_BITS = 549
        const val TIMING_BITS = 141
        /** Guard against 10-bit IODnav reuse after 4 hours (14,400 s) */
        internal const val IOD_WRAP_SECONDS = 14_400L
        private const val AMBIGUOUS_IOD = -1
        private val STORED_TYPES = setOf(1, 2, 3, 4, 5, 6, 10)
        private val TIMING_TYPES = setOf(6, 10)
        private val CED_PARTS = listOf(
            Part(1, 6, 0, 120),
            Part(2, 6, 120, 120),
            Part(3, 6, 240, 122),
            Part(4, 6, 362, 120),
            Part(5, 6, 482, 67)
        )
        private val TIMING_PARTS = listOf(
            Part(6, 6, 0, 99),
            Part(10, 86, 99, 42)
        )
        private val CED_PART_BY_TYPE: Array<Part?> = arrayOfNulls<Part>(6).apply {
            for (p in CED_PARTS) this[p.type] = p
        }

        private fun withinIodWrap(a: Gst, b: Gst): Boolean =
            kotlin.math.abs(a.totalSeconds - b.totalSeconds) <= IOD_WRAP_SECONDS

        /**
         * End of the 2 s page starting at [gst], or `sf + 31 s` when [gst] is subframe-aligned.
         * Page 14 of a subframe spans `[sf + 29, sf + 31]`, so `sf + 31 s` is the tight upper
         * bound over all 15 pages in [laterByPageEnd] while failing closed against every valid
         * `forwardDeadline` (`<= sf + 25 s`) and still permitting `timeCertain = false` words in
         * `gstNav` (`gstNav + 31 <= gstMack + 3 <= forwardDeadline`).
         */
        private fun effectivePageEnd(gst: Gst): Gst =
            if (gst.isSubframe) gst.addSubframes(1).addSeconds(1) else gst.addSeconds(2)

        private fun earlierByPageEnd(a: Gst, b: Gst): Gst {
            val aEnd = effectivePageEnd(a)
            val bEnd = effectivePageEnd(b)
            return if (aEnd < bEnd || (aEnd == bEnd && a <= b)) a else b
        }

        private fun laterByPageEnd(a: Gst, b: Gst): Gst {
            val aEnd = effectivePageEnd(a)
            val bEnd = effectivePageEnd(b)
            return if (aEnd > bEnd || (aEnd == bEnd && a >= b)) a else b
        }

        private fun Gst.subtractSecondsClamped(seconds: Long): Gst =
            Gst.fromTotalSeconds(maxOf(0L, totalSeconds - seconds))

        private fun Gst.subtractSubframesClamped(subframes: Int): Gst =
            subtractSecondsClamped(subframes.toLong() * Gst.SECS_PER_SUBFRAME)
    }
}
