// SPDX-License-Identifier: GPL-3.0-only
package org.silicavm.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import org.silicavm.app.ui.MainScreen
import org.silicavm.app.ui.theme.SilicaVmTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SilicaVmTheme {
                MainScreen()
            }
        }
    }
}
