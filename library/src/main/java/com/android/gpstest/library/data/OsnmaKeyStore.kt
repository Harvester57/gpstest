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

    /** Preference keys used by [OsnmaKeyStore], passed directly in pure-JVM unit tests */
    internal data class PrefKeys(
        val merkleRoot: String,
        val revokedMerkleRoot: String,
        val publicKeys: String,
        val teslaKey: String,
        val dsm: String,
        val navData: String
    ) {
        companion object {
            fun from(context: Context): PrefKeys = PrefKeys(
                merkleRoot = context.getString(R.string.pref_key_osnma_merkle_root),
                revokedMerkleRoot = context.getString(R.string.pref_key_osnma_revoked_merkle_root),
                publicKeys = context.getString(R.string.pref_key_osnma_public_keys),
                teslaKey = context.getString(R.string.pref_key_osnma_tesla_key),
                dsm = context.getString(R.string.pref_key_osnma_dsm),
                navData = context.getString(R.string.pref_key_osnma_nav_data)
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
    fun merkleRoot(context: Context, prefs: SharedPreferences): ByteArray? {
        val imported = prefs.getString(context.getString(R.string.pref_key_osnma_merkle_root), null)
        val root = imported ?: GALILEO_MERKLE_ROOT
        val revoked = prefs.getString(
            context.getString(R.string.pref_key_osnma_revoked_merkle_root),
            null
        )
        return if (root == revoked) null else hexToBytes(root)
    }

    /** True after an OSNMA Alert Message, until new key material is imported */
    fun isRevoked(context: Context, prefs: SharedPreferences): Boolean =
        merkleRoot(context, prefs) == null &&
                prefs.getStringSet(context.getString(R.string.pref_key_osnma_public_keys), null)
                        .isNullOrEmpty()

    /**
     * Public keys to use: the ones stored (received from the signal or imported), plus the
     * built-in ones that the Merkle tree root in use authenticates
     */
    fun publicKeys(context: Context, prefs: SharedPreferences): List<OsnmaPublicKey> {
        val stored = storedPublicKeys(context, prefs)
        val builtIn = merkleRoot(context, prefs)?.let { GalileoKeys.builtInKeys(it) } ?: emptyList()
        val storedPkids = stored.map { it.pkid }.toSet()
        return (stored + builtIn.filter { it.pkid !in storedPkids }).sortedBy { it.pkid }
    }

    private fun storedPublicKeys(context: Context, prefs: SharedPreferences): List<OsnmaPublicKey> {
        val stored = prefs.getStringSet(
            context.getString(R.string.pref_key_osnma_public_keys),
            emptySet()
        )
            ?: emptySet()
        return stored.mapNotNull { entry ->
            val parts = entry.split('|')
            if (parts.size != 3) return@mapNotNull null
            val pkid = parts[0].toIntOrNull() ?: return@mapNotNull null
            val source = runCatching { KeySource.valueOf(parts[1]) }.getOrNull()
                ?: return@mapNotNull null
            OsnmaPublicKey.fromSec1(pkid, hexToBytes(parts[2]), source)
        }.sortedBy { it.pkid }
    }

    fun savePublicKey(context: Context, prefs: SharedPreferences, key: OsnmaPublicKey) {
        val prefKey = context.getString(R.string.pref_key_osnma_public_keys)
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
    ): ImportedKeyMaterial {
        val material = OsnmaKeyFiles.parse(content, fileName)
        if (material.merkleRoot == null && material.publicKeys.isEmpty()) {
            throw OsnmaKeyFiles.ImportException("No OSNMA key material found")
        }
        material.merkleRoot?.let {
            val hex = bytesToHex(it)
            val editor = prefs.edit()
            if (hex == GALILEO_MERKLE_ROOT) {
                editor.remove(context.getString(R.string.pref_key_osnma_merkle_root))
            } else {
                editor.putString(context.getString(R.string.pref_key_osnma_merkle_root), hex)
            }
            editor.apply()
        }
        material.publicKeys.forEach { savePublicKey(context, prefs, it) }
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
        val current = prefs.getString(keys.merkleRoot, null) ?: GALILEO_MERKLE_ROOT
        prefs.edit()
            .putString(keys.revokedMerkleRoot, current)
            .remove(keys.publicKeys)
            .remove(keys.teslaKey)
            .remove(keys.dsm)
            .remove(keys.navData)
            .apply()
    }

    /** The last verified TESLA key, for a warm start, or null */
    fun teslaKey(context: Context, prefs: SharedPreferences): StoredTeslaKey? =
        prefs.getString(context.getString(R.string.pref_key_osnma_tesla_key), null)
            ?.let { StoredTeslaKey.decode(it) }

    fun saveTeslaKey(context: Context, prefs: SharedPreferences, key: StoredTeslaKey) {
        prefs.edit()
            .putString(context.getString(R.string.pref_key_osnma_tesla_key), key.encode())
            .apply()
    }

    fun clearTeslaKey(context: Context, prefs: SharedPreferences) {
        prefs.edit().remove(context.getString(R.string.pref_key_osnma_tesla_key)).apply()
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
    ): String? {
        val saved = prefs.getString(context.getString(R.string.pref_key_osnma_dsm), null)
            ?: return null
        val savedAt = saved.substringBefore('|').toLongOrNull() ?: return null
        if (nowUtcMillis - savedAt !in 0..MAX_DSM_AGE_MILLIS) return null
        return saved.substringAfter('|').takeIf { it.isNotEmpty() }
    }

    fun saveDsm(
        context: Context,
        prefs: SharedPreferences,
        dsm: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) {
        if (dsm.isEmpty()) {
            clearDsm(context, prefs)
            return
        }
        prefs.edit()
            .putString(context.getString(R.string.pref_key_osnma_dsm), "$nowUtcMillis|$dsm")
            .apply()
    }

    fun clearDsm(context: Context, prefs: SharedPreferences) {
        prefs.edit().remove(context.getString(R.string.pref_key_osnma_dsm)).apply()
    }

    /** The TESLA root key is renewed rarely, but old pieces are of little use after a few days */
    private const val MAX_DSM_AGE_MILLIS = 3 * 24 * 3600 * 1000L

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
        prefKey: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ): String? {
        val saved = prefs.getString(prefKey, null) ?: return null
        val sep = saved.indexOf('|')
        if (sep <= 0) return null
        val savedAt = saved.substring(0, sep).toLongOrNull() ?: return null
        if (nowUtcMillis < savedAt) return null
        val age = nowUtcMillis - savedAt
        if (age !in 0..MAX_NAV_DATA_AGE_MILLIS) return null
        return saved.substring(sep + 1).takeIf { it.isNotEmpty() }
    }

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
        prefKey: String,
        data: String,
        nowUtcMillis: Long = System.currentTimeMillis()
    ) {
        if (data.isEmpty()) {
            clearNavData(prefs, prefKey)
            return
        }
        prefs.edit()
            .putString(prefKey, "$nowUtcMillis|$data")
            .apply()
    }

    fun clearNavData(context: Context, prefs: SharedPreferences) =
        clearNavData(prefs, context.getString(R.string.pref_key_osnma_nav_data))

    internal fun clearNavData(prefs: SharedPreferences, prefKey: String) {
        prefs.edit().remove(prefKey).apply()
    }

    /** Saved Galileo ephemeris, clock and health blocks expire after 4 hours */
    internal const val MAX_NAV_DATA_AGE_MILLIS = 4 * 3600 * 1000L

    /** Forgets all stored keys, the imported Merkle tree root, DSM parts and navigation data */
    fun clear(context: Context, prefs: SharedPreferences) =
        clear(prefs, PrefKeys.from(context))

    internal fun clear(prefs: SharedPreferences, keys: PrefKeys) {
        prefs.edit()
            .remove(keys.publicKeys)
            .remove(keys.merkleRoot)
            .remove(keys.teslaKey)
            .remove(keys.dsm)
            .remove(keys.navData)
            .apply()
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02X".format(it.toInt() and 0xFF) }
}
