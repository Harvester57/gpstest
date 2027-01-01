/*
 * Copyright (C) 2019 Sean J. Barbeau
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
package com.android.gpstest

import android.location.GnssStatus
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import com.android.gpstest.library.model.GnssType
import com.android.gpstest.library.util.CarrierFreqUtils
import com.android.gpstest.library.util.SatelliteUtil.toSatelliteStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented tests for platform [GnssStatus.Builder] conversions that require a real Android
 * runtime. Pure-JVM [com.android.gpstest.library.util.SatelliteUtils] tests live in `:library`.
 */
@RunWith(AndroidJUnit4::class)
class SatelliteUtilsTest {

    /**
     * Test converting a platform [GnssStatus] built via the API 30+ 12-argument Builder to
     * [com.android.gpstest.library.model.SatelliteStatus] objects without invoking API 37+ methods
     * on pre-37 devices
     */
    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.R)
    fun testGnssStatusToSatelliteStatusApi30Builder() {
        val gnssStatus = GnssStatus.Builder()
            .addSatellite(
                GnssStatus.CONSTELLATION_GPS,
                1,
                32.0f,
                45.0f,
                180.0f,
                true,
                true,
                true,
                true,
                1575420000f,
                true,
                28.0f,
            )
            .build()

        val statuses = gnssStatus.toSatelliteStatus()
        assertEquals(1, statuses.size)
        assertEquals(GnssType.NAVSTAR, statuses[0].gnssType)
        assertTrue(statuses[0].hasCarrierFrequency)
        assertTrue(statuses[0].hasBasebandCn0DbHz)
        assertFalse(statuses[0].hasCodeType)
        assertEquals("L1", CarrierFreqUtils.getCarrierFrequencyLabel(statuses[0]))
    }

    /**
     * Test converting a platform [GnssStatus] built via the API 37+ 18-argument Builder with L1
     * ("C") and L1C ("L") code types to [com.android.gpstest.library.model.SatelliteStatus] objects
     * (#690)
     */
    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.CINNAMON_BUN)
    fun testGnssStatusToSatelliteStatusApi37CodeType() {
        val gnssStatus = GnssStatus.Builder()
            .addSatellite(
                GnssStatus.CONSTELLATION_GPS,
                1,
                33.0f,
                45.0f,
                180.0f,
                true,
                true,
                true,
                true,
                1575420000f,
                true,
                29.0f,
                true,
                "C",
                false,
                0L,
                false,
                0.0,
            )
            .addSatellite(
                GnssStatus.CONSTELLATION_GPS,
                1,
                31.0f,
                45.0f,
                180.0f,
                true,
                true,
                true,
                true,
                1575420000f,
                true,
                27.0f,
                true,
                "L",
                false,
                0L,
                false,
                0.0,
            )
            .build()

        val statuses = gnssStatus.toSatelliteStatus()
        assertEquals(2, statuses.size)
        assertTrue(statuses[0].hasCodeType)
        assertEquals("C", statuses[0].codeType)
        assertEquals("L1", CarrierFreqUtils.getCarrierFrequencyLabel(statuses[0]))
        assertTrue(statuses[1].hasCodeType)
        assertEquals("L", statuses[1].codeType)
        assertEquals("L1C", CarrierFreqUtils.getCarrierFrequencyLabel(statuses[1]))
    }
}