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
package com.android.gpstest.library.data

import android.content.Context
import android.content.SharedPreferences
import com.android.gpstest.library.R
import com.android.gpstest.library.osnma.GalileoKeys
import com.android.gpstest.library.osnma.ImportedKeyMaterial
import com.android.gpstest.library.osnma.KeySource
import com.android.gpstest.library.osnma.OsnmaKeyFiles
import com.android.gpstest.library.osnma.OsnmaPublicKey
import com.android.gpstest.library.osnma.StoredTeslaKey

/**
 * Persists the OSNMA cryptographic material in SharedPreferences: public keys received from the
 * signal or imported by the user, and an optional imported Merkle tree root that replaces the
 * built-in one.
 */
object OsnmaKeyStore {

    /** Serializes multi-step preference mutations and epoch-guarded writes across threads */
    private val lock = Any()

    /** Preference keys used by [OsnmaKeyStore], passed directly in pure-JVM unit tests */
    internal data class PrefKeys(
        val merkleRoot: String,
        val revokedMerkleRoot: String,
        val publicKeys: String,
        val teslaKey: String,
        val dsm: String,
        val navData: String,
        val clearEpoch: String
    ) {
        companion object {
            fun from(context: Context): PrefKeys = PrefKeys(
                merkleRoot = context.getString(R.string.pref_key_osnma_merkle_root),
                revokedMerkleRoot = context.getString(R.string.pref_key_osnma_revoked_merkle_root),
                publicKeys = context.getString(R.string.pref_key_osnma_public_keys),
                teslaKey = context.getString(R.string.pref_key_osnma_tesla_key),
                dsm = context.getString(R.string.pref_key_osnma_dsm),
                navData = context.getString(R.string.pref_key_osnma_nav_data),
                clearEpoch = context.getString(R.string.pref_key_osnma_clear_epoch)
            )
        }
    }

    /**
     * Root of the Galileo OSNMA Merkle tree, which authenticates the ECDSA public keys built into
     * the app or broadcast in the signal (DSM-PKR, every 6 hours)
     */
    const val GALILEO_MERKLE_ROOT = GalileoKeys.MERKLE_ROOT

    /**
     * The Merkle tree root in use: an imported one, or the built-in one. Null if an OSNMA Alert
     * Message revoked it.
     */
    fun merkleRoot(context: Context, prefs: SharedPreferences): ByteArray? =
        merkleRoot(prefs, PrefKeys.from(context))

    internal fun merkleRoot(prefs: SharedPreferences, keys: PrefKeys): ByteArray? {
        val imported = prefs.getString(keys.merkleRoot, null)
        val root = imported ?: GALILEO_MERKLE_ROOT
        val revoked = prefs.getString(keys.revokedMerkleRoot, null)
        return if (root == revoked) null else hexToBytes(root)
    }

    /** True after an OSNMA Alert Message, until new key material is imported */
    fun isRevoked(context: Context, prefs: SharedPreferences): Boolean =
        isRevoked(prefs, PrefKeys.from(context))

    internal fun isRevoked(prefs: SharedPreferences, keys: PrefKeys): Boolean =
        merkleRoot(prefs, keys) == null &&
                prefs.getStringSet(keys.publicKeys, null).isNullOrEmpty()

    /**
     * Public keys to use: the ones stored (received from the signal or imported), plus the
     * built-in ones that the Merkle tree root in use authenticates
     */
    fun publicKeys(context: Context, prefs: SharedPreferences): List<OsnmaPublicKey> =
        publicKeys(prefs, PrefKeys.from(context))

    internal fun publicKeys(prefs: SharedPreferences, keys: PrefKeys): List<OsnmaPublicKey> {
        val stored = storedPublicKeys(prefs, keys)
        val builtIn = merkleRoot(prefs, keys)?.let { GalileoKeys.builtInKeys(it) } ?: emptyList()
        val storedPkids = stored.map { it.pkid }.toSet()
        return (stored + builtIn.filter { it.pkid !in storedPkids }).sortedBy { it.pkid }
    }

    private fun storedPublicKeys(prefs: SharedPreferences, keys: PrefKeys): List<OsnmaPublicKey> {
        val stored = prefs.getStringSet(keys.publicKeys, emptySet()) ?: emptySet()
        return stored.mapNotNull { entry ->
            val parts = entry.split('|')
            if (parts.size != 3) return@mapNotNull null
            val pkid = parts[0].toIntOrNull() ?: return@mapNotNull null
            val source = runCatching { KeySource.valueOf(parts[1]) }.getOrNull()
                ?: return@mapNotNull null
            OsnmaPublicKey.fromSec1(pkid, hexToBytes(parts[2]), source)
        }.sortedBy { it.pkid }
    }

    fun savePublicKey(context: Context, prefs: SharedPreferences, key: OsnmaPublicKey) =
        savePublicKey(prefs, PrefKeys.from(context), key)

    internal fun savePublicKey(prefs: SharedPreferences, keys: PrefKeys, key: OsnmaPublicKey) {
        synchronized(lock) {
            savePublicKeyLocked(prefs, keys, key)
        }
    }

    internal fun savePublicKeyIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        key: OsnmaPublicKey,
        expectedEpoch: Long
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch || isRevoked(prefs, keys)) return false
        savePublicKeyLocked(prefs, keys, key)
        true
    }

    private fun savePublicKeyLocked(prefs: SharedPreferences, keys: PrefKeys, key: OsnmaPublicKey) {
        val prefKey = keys.publicKeys
        val existing = prefs.getStringSet(prefKey, emptySet())?.toMutableSet() ?: mutableSetOf()
        // One key per PKID, and only keep the two most recent PKIDs (current and next)
        existing.removeAll { it.substringBefore('|') == key.pkid.toString() }
        existing.add("${key.pkid}|${key.source.name}|${bytesToHex(key.sec1)}")
        val trimmed = existing
            .sortedBy { it.substringBefore('|').toIntOrNull() ?: 0 }
            .takeLast(2)
            .toSet()
        prefs.edit().putStringSet(prefKey, trimmed).apply()
    }

    /**
     * Imports a file downloaded from the GSC (Merkle tree XML, public key XML, certificate or
     * PEM). Throws [OsnmaKeyFiles.ImportException] if nothing usable is found.
     */
    fun import(
        context: Context,
        prefs: SharedPreferences,
        content: ByteArray,
        fileName: String?
    ): ImportedKeyMaterial = import(prefs, PrefKeys.from(context), content, fileName)

    internal fun import(
        prefs: SharedPreferences,
        keys: PrefKeys,
        content: ByteArray,
        fileName: String?
    ): ImportedKeyMaterial {
        val material = OsnmaKeyFiles.parse(content, fileName)
        if (material.merkleRoot == null && material.publicKeys.isEmpty()) {
            throw OsnmaKeyFiles.ImportException("No OSNMA key material found")
        }
        synchronized(lock) {
            material.merkleRoot?.let {
                val hex = bytesToHex(it)
                val editor = prefs.edit()
                if (hex == GALILEO_MERKLE_ROOT) {
                    editor.remove(keys.merkleRoot)
                } else {
                    editor.putString(keys.merkleRoot, hex)
                }
                editor.apply()
            }
            material.publicKeys.forEach { savePublicKeyLocked(prefs, keys, it) }
        }
        return material
    }

    /**
     * Handles an authenticated OSNMA Alert Message (OSNMA SIS ICD section 5.6): the Merkle tree and
     * all keys must no longer be trusted, until a new Merkle tree is imported.
     *
     * An imported Merkle tree root is kept, so that [merkleRoot] keeps matching the revoked root
     * and stays null. Removing it would make [merkleRoot] fall back to the built-in root and
     * trust the built-in keys again.
     */
    fun revokeAll(context: Context, prefs: SharedPreferences) =
        revokeAll(prefs, PrefKeys.from(context))

    internal fun revokeAll(prefs: SharedPreferences, keys: PrefKeys) {
        synchronized(lock) {
            val current = prefs.getString(keys.merkleRoot, null) ?: GALILEO_MERKLE_ROOT
            prefs.edit()
                .putString(keys.revokedMerkleRoot, current)
                .remove(keys.publicKeys)
                .remove(keys.teslaKey)
                .remove(keys.dsm)
                .remove(keys.navData)
                .apply()
        }
    }

    /** The last verified TESLA key, for a warm start, or null */
    fun teslaKey(context: Context, prefs: SharedPreferences): StoredTeslaKey? =
        teslaKey(prefs, PrefKeys.from(context))

    internal fun teslaKey(prefs: SharedPreferences, keys: PrefKeys): StoredTeslaKey? =
        prefs.getString(keys.teslaKey, null)?.let { StoredTeslaKey.decode(it) }

    fun saveTeslaKey(context: Context, prefs: SharedPreferences, key: StoredTeslaKey) =
        saveTeslaKey(prefs, PrefKeys.from(context), key)

    internal fun saveTeslaKey(prefs: SharedPreferences, keys: PrefKeys, key: StoredTeslaKey) {
        synchronized(lock) {
            prefs.edit()
                .putString(keys.teslaKey, key.encode())
                .apply()
        }
    }

    internal fun saveTeslaKeyIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        key: StoredTeslaKey,
        expectedEpoch: Long
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch || isRevoked(prefs, keys)) return false
        prefs.edit()
            .putString(keys.teslaKey, key.encode())
            .apply()
        true
    }

    fun clearTeslaKey(context: Context, prefs: SharedPreferences) =
        clearTeslaKey(prefs, PrefKeys.from(context))

    internal fun clearTeslaKey(prefs: SharedPreferences, keys: PrefKeys) {
        synchronized(lock) {
            prefs.edit().remove(keys.teslaKey).apply()
        }
    }

    internal fun clearTeslaKeyIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        expectedEpoch: Long
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch) return false
        prefs.edit().remove(keys.teslaKey).apply()
        true
    }

    /**
     * DSM bytes (TESLA root key and public key messages) collected in an earlier session, or null
     * if none were saved in the last [MAX_DSM_AGE_MILLIS]. Wrong bytes can't do harm: the
     * messages are only used after their signature or Merkle tree check passes.
     */
    fun dsm(
        context: Context,
        prefs: SharedPreferences,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? = dsm(prefs, PrefKeys.from(context), nowUtcMillis)

    internal fun dsm(
        prefs: SharedPreferences,
        keys: PrefKeys,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? = readTimestamped(prefs, keys.dsm, MAX_DSM_AGE_MILLIS, nowUtcMillis)

    fun saveDsm(
        context: Context,
        prefs: SharedPreferences,
        dsm: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) = saveDsm(prefs, PrefKeys.from(context), dsm, nowUtcMillis)

    internal fun saveDsm(
        prefs: SharedPreferences,
        keys: PrefKeys,
        dsm: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) {
        synchronized(lock) {
            if (dsm.isEmpty()) {
                prefs.edit().remove(keys.dsm).apply()
                return
            }
            prefs.edit()
                .putString(keys.dsm, "$nowUtcMillis|$dsm")
                .apply()
        }
    }

    internal fun saveDsmIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        dsm: String,
        expectedEpoch: Long,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch || isRevoked(prefs, keys)) return false
        if (dsm.isEmpty()) {
            prefs.edit().remove(keys.dsm).apply()
        } else {
            prefs.edit().putString(keys.dsm, "$nowUtcMillis|$dsm").apply()
        }
        true
    }

    fun clearDsm(context: Context, prefs: SharedPreferences) =
        clearDsm(prefs, PrefKeys.from(context))

    internal fun clearDsm(prefs: SharedPreferences, keys: PrefKeys) {
        synchronized(lock) {
            prefs.edit().remove(keys.dsm).apply()
        }
    }

    internal fun clearDsmIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        expectedEpoch: Long
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch) return false
        prefs.edit().remove(keys.dsm).apply()
        true
    }

    /** The TESLA root key is renewed rarely, but old pieces are of little use after a few days */
    internal const val MAX_DSM_AGE_MILLIS = 3 * 24 * 3600 * 1000L

    /**
     * Complete Galileo CED navigation data (word types 1 to 5) collected in an earlier session,
     * or null if none was saved in the last [MAX_NAV_DATA_AGE_MILLIS]. Saved blocks are treated
     * as untrusted candidates and only accepted after an OSNMA MAC tag verifies them.
     */
    fun navData(
        context: Context,
        prefs: SharedPreferences,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? =
        navData(prefs, context.getString(R.string.pref_key_osnma_nav_data), nowUtcMillis)

    internal fun navData(
        prefs: SharedPreferences,
        keys: PrefKeys,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? = navData(prefs, keys.navData, nowUtcMillis)

    internal fun navData(
        prefs: SharedPreferences,
        prefKey: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? = readTimestamped(prefs, prefKey, MAX_NAV_DATA_AGE_MILLIS, nowUtcMillis)

    fun saveNavData(
        context: Context,
        prefs: SharedPreferences,
        data: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) = saveNavData(
        prefs,
        context.getString(R.string.pref_key_osnma_nav_data),
        data,
        nowUtcMillis
    )

    internal fun saveNavData(
        prefs: SharedPreferences,
        keys: PrefKeys,
        data: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) = saveNavData(prefs, keys.navData, data, nowUtcMillis)

    internal fun saveNavData(
        prefs: SharedPreferences,
        prefKey: String,
        data: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) {
        synchronized(lock) {
            if (data.isEmpty()) {
                prefs.edit().remove(prefKey).apply()
                return
            }
            prefs.edit()
                .putString(prefKey, "$nowUtcMillis|$data")
                .apply()
        }
    }

    internal fun saveNavDataIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        data: String,
        expectedEpoch: Long,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch || isRevoked(prefs, keys)) return false
        if (data.isEmpty()) {
            prefs.edit().remove(keys.navData).apply()
        } else {
            prefs.edit().putString(keys.navData, "$nowUtcMillis|$data").apply()
        }
        true
    }

    fun clearNavData(context: Context, prefs: SharedPreferences) =
        clearNavData(prefs, context.getString(R.string.pref_key_osnma_nav_data))

    internal fun clearNavData(prefs: SharedPreferences, keys: PrefKeys) =
        clearNavData(prefs, keys.navData)

    internal fun clearNavData(prefs: SharedPreferences, prefKey: String) {
        synchronized(lock) {
            prefs.edit().remove(prefKey).apply()
        }
    }

    internal fun clearNavDataIfEpoch(
        prefs: SharedPreferences,
        keys: PrefKeys,
        expectedEpoch: Long
    ): Boolean = synchronized(lock) {
        if (clearEpoch(prefs, keys) != expectedEpoch) return false
        prefs.edit().remove(keys.navData).apply()
        true
    }

    /** Saved Galileo ephemeris, clock and health blocks expire after 4 hours */
    internal const val MAX_NAV_DATA_AGE_MILLIS = 4 * 3600 * 1000L

    /** Monotonic counter incremented on every user-initiated [clear] */
    internal fun clearEpoch(prefs: SharedPreferences, keys: PrefKeys): Long =
        prefs.getLong(keys.clearEpoch, 0L)

    /** Forgets all stored keys, the imported Merkle tree root, DSM parts and navigation data */
    fun clear(context: Context, prefs: SharedPreferences) =
        clear(prefs, PrefKeys.from(context))

    internal fun clear(prefs: SharedPreferences, keys: PrefKeys) {
        synchronized(lock) {
            val nextEpoch = prefs.getLong(keys.clearEpoch, 0L) + 1L
            prefs.edit()
                .remove(keys.publicKeys)
                .remove(keys.merkleRoot)
                .remove(keys.teslaKey)
                .remove(keys.dsm)
                .remove(keys.navData)
                .putLong(keys.clearEpoch, nextEpoch)
                .apply()
        }
    }

    private fun readTimestamped(
        prefs: SharedPreferences,
        prefKey: String,
        maxAgeMillis: Long,
        nowUtcMillis: Long
    ): String? {
        val saved = prefs.getString(prefKey, null) ?: return null
        val sep = saved.indexOf('|')
        if (sep <= 0) return null
        val savedAt = saved.substring(0, sep).toLongOrNull() ?: return null
        if (nowUtcMillis < savedAt) return null
        if (nowUtcMillis - savedAt !in 0..maxAgeMillis) return null
        return saved.substring(sep + 1).takeIf { it.isNotEmpty() }
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02X".format(it.toInt() and 0xFF) }
}
