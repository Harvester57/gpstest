/*
 * Copyright (C) 2018-2026 Sean J. Barbeau (sjbarbeau@gmail.com)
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
package com.android.gpstest.util

import android.app.Application
import android.content.Context
import android.content.res.Configuration
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.android.gpstest.library.model.CoordinateType
import com.android.gpstest.library.util.LibUIUtils
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.util.Locale

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = Application::class)
class LibUIUtilsFormatTest {

    @Test
    fun testGetDMSFromLocationLat() {
        // Test German
        val deContext = localizedContext(Locale.GERMANY)
        var dms = LibUIUtils.getDMSFromLocation(deContext, -42.853583, CoordinateType.LATITUDE)
        assertEquals("S\t\u200742° 51' 12,90\"", dms)

        // Test English
        val usContext = localizedContext(Locale.US)
        dms = LibUIUtils.getDMSFromLocation(usContext, -42.853583, CoordinateType.LATITUDE)
        assertEquals("S\t\u200742° 51' 12.90\"", dms)
    }

    @Test
    fun testGetDMSFromLocationLon() {
        // Test German
        val deContext = localizedContext(Locale.GERMANY)
        var dms = LibUIUtils.getDMSFromLocation(deContext, 47.64896, CoordinateType.LONGITUDE)
        assertEquals("E\t047° 38' 56,26\"", dms)

        // Test English
        val usContext = localizedContext(Locale.US)
        dms = LibUIUtils.getDMSFromLocation(usContext, 47.64896, CoordinateType.LONGITUDE)
        assertEquals("E\t047° 38' 56.26\"", dms)
    }

    @Test
    fun testGetDDMFromLocationLat() {
        // Test German
        val deContext = localizedContext(Locale.GERMANY)
        var ddm = LibUIUtils.getDDMFromLocation(deContext, 24.15346, CoordinateType.LATITUDE)
        assertEquals("N\t\u200724° 09,208", ddm)

        // Test English
        val usContext = localizedContext(Locale.US)
        ddm = LibUIUtils.getDDMFromLocation(usContext, 24.15346, CoordinateType.LATITUDE)
        assertEquals("N\t\u200724° 09.208", ddm)
    }

    @Test
    fun testGetDDMFromLocationLon() {
        // Test English
        val usContext = localizedContext(Locale.US)
        var ddm = LibUIUtils.getDDMFromLocation(usContext, -150.94523, CoordinateType.LONGITUDE)
        assertEquals("W\t150° 56.714", ddm)

        // Test German
        val deContext = localizedContext(Locale.GERMANY)
        ddm = LibUIUtils.getDDMFromLocation(deContext, -150.94523, CoordinateType.LONGITUDE)
        assertEquals("W\t150° 56,714", ddm)
    }

    private fun localizedContext(locale: Locale): Context {
        val baseContext = ApplicationProvider.getApplicationContext<Application>()
        val config = Configuration(baseContext.resources.configuration).apply {
            setLocale(locale)
        }
        return baseContext.createConfigurationContext(config)
    }
}
