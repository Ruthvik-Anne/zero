package ai.zero.app

import android.content.Context
import ai.zero.app.data.PairingStore
import ai.zero.app.data.SecurePrefs
import ai.zero.app.data.SettingsStore
import ai.zero.app.mesh.MeshController

/** Manual dependency graph. One instance per process. */
class AppContainer(context: Context) {
    val securePrefs = SecurePrefs(context)
    val pairing = PairingStore(securePrefs)
    val settings = SettingsStore(context)
    val mesh = MeshController(context, pairing, settings)
}
