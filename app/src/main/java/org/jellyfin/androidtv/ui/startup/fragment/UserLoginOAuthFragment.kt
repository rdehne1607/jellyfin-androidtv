package org.jellyfin.androidtv.ui.startup.fragment

import android.os.Bundle
import android.view.View
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.jellyfin.androidtv.R
import org.jellyfin.androidtv.ui.startup.UserLoginViewModel
import org.koin.androidx.viewmodel.ext.android.activityViewModel

class UserLoginOAuthFragment : Fragment(R.layout.fragment_user_login_oauth) {
	private val model: UserLoginViewModel by activityViewModel()

	override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
		super.onViewCreated(view, savedInstanceState)
		val message = view.findViewById<TextView>(R.id.oauth_message)
		val code = view.findViewById<TextView>(R.id.oauth_code)
		val retry = view.findViewById<View>(R.id.oauth_retry)
		viewLifecycleOwner.lifecycleScope.launch {
			viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
				suspend fun start() {
					retry.visibility = View.GONE
					message.setText(R.string.login_authenticating)
					code.text = ""
					try {
						model.signInWithOAuth { uri, userCode ->
							message.text = getString(R.string.login_oauth_visit, uri)
							code.text = userCode
						}
					} catch (err: CancellationException) {
						throw err
					} catch (_: Exception) {
						// Avoid logging provider responses, access tokens or device codes.
						message.setText(R.string.login_oauth_failed)
						code.text = ""
						retry.visibility = View.VISIBLE
						retry.requestFocus()
					}
				}

				retry.setOnClickListener { launch { start() } }
				start()
			}
		}
	}
}
