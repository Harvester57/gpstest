/*
 * Copyright (C) 2021 Sean J. Barbeau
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

import android.location.GnssAntennaInfo
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import com.android.gpstest.library.util.FormatUtils.toLog
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FormatUtilsTest {

    /**
     * Test writing GnssAntennaInfo to CSV format (only runs on Android R or higher)
     */
    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.R)
    fun testSerializeGnssAntennaInfo() {
        val builder = GnssAntennaInfo.Builder()
        builder.setCarrierFrequencyMHz(1575.42)
        builder.setPhaseCenterOffset(
            GnssAntennaInfo.PhaseCenterOffset(
                1.2, 0.1,
                3.4, 0.2,
                5.6, 0.3,
            )
        )
        builder.setPhaseCenterVariationCorrections(
            GnssAntennaInfo.SphericalCorrections(
                buildPhaseCenterVariationCorrectionsArray(),
                buildPhaseCenterVariationCorrectionsUncertaintyArray(),
            )
        )
        builder.setSignalGainCorrections(
            GnssAntennaInfo.SphericalCorrections(
                buildSignalGainCorrectionsArray(),
                buildSignalGainCorrectionsUncertaintyArray(),
            )
        )

        val expected = "GnssAntennaInfo,1575.42,1.2,0.1,3.4,0.2,5.6,0.3," +
            "[11.22 33.44 55.66 77.88; 10.2 30.4 50.6 70.8; 12.2 34.4 56.6 78.8]," +
            "[0.1 0.2 0.3 0.4; 1.1 1.2 1.3 1.4; 2.1 2.2 2.3 2.4],60.0,120.0," +
            "[9.8 8.7 7.6 6.5; 5.4 4.3 3.2 2.1; 1.3 2.4 3.5 4.6]," +
            "[0.11 0.22 0.33 0.44; 0.55 0.66 0.77 0.88; 0.91 0.92 0.93 0.94],60.0,120.0"
        assertEquals(expected, builder.build().toLog())
    }

    private fun buildPhaseCenterVariationCorrectionsArray(): Array<DoubleArray> {
        val array1: DoubleArray = doubleArrayOf(11.22, 33.44, 55.66, 77.88)
        val array2: DoubleArray = doubleArrayOf(10.2, 30.4, 50.6, 70.8)
        val array3: DoubleArray = doubleArrayOf(12.2, 34.4, 56.6, 78.8)
        return arrayOf(array1, array2, array3)
    }

    private fun buildPhaseCenterVariationCorrectionsUncertaintyArray(): Array<DoubleArray> {
        val array1: DoubleArray = doubleArrayOf(0.1, 0.2, 0.3, 0.4)
        val array2: DoubleArray = doubleArrayOf(1.1, 1.2, 1.3, 1.4)
        val array3: DoubleArray = doubleArrayOf(2.1, 2.2, 2.3, 2.4)
        return arrayOf(array1, array2, array3)
    }

    private fun buildSignalGainCorrectionsArray(): Array<DoubleArray> {
        val array1: DoubleArray = doubleArrayOf(9.8, 8.7, 7.6, 6.5)
        val array2: DoubleArray = doubleArrayOf(5.4, 4.3, 3.2, 2.1)
        val array3: DoubleArray = doubleArrayOf(1.3, 2.4, 3.5, 4.6)
        return arrayOf(array1, array2, array3)
    }

    private fun buildSignalGainCorrectionsUncertaintyArray(): Array<DoubleArray> {
        val array1: DoubleArray = doubleArrayOf(0.11, 0.22, 0.33, 0.44)
        val array2: DoubleArray = doubleArrayOf(0.55, 0.66, 0.77, 0.88)
        val array3: DoubleArray = doubleArrayOf(0.91, 0.92, 0.93, 0.94)
        return arrayOf(array1, array2, array3)
    }
}