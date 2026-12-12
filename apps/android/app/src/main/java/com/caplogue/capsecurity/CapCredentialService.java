package com.caplogue.capsecurity;

import android.app.PendingIntent;
import android.content.Intent;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.util.Log;
import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.provider.BeginCreateCredentialRequest;
import androidx.credentials.provider.BeginCreateCredentialResponse;
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialOption;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialResponse;
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.provider.CreateEntry;
import androidx.credentials.provider.CredentialProviderService;
import androidx.credentials.provider.ProviderClearCredentialStateRequest;
import androidx.credentials.provider.PublicKeyCredentialEntry;

/**
 * #1660: CAP SECURITY in Android's "Passwords, passkeys and accounts" (Android 14 and later): the vault's
 * passkeys for sign-ins in other apps and in browsers (Chrome and the others on Credential Manager's
 * privileged list), and new passkeys saved to the vault.
 *
 * Like the autofill service, this service holds no item and cannot see the vault: the vault's items exist only
 * in the vault page's memory. So it cannot say which passkeys there are for a site before the owner opens the
 * vault, and answers every passkey request with one entry ("Passkey from CAP SECURITY") or one place to save to.
 * Choosing it starts PasskeyActivity, which checks who is asking (Caller.java), opens the vault behind the
 * fingerprint and the vault's own unlock (master password, passkey or YubiKey), lets the owner pick a passkey
 * of exactly that site (or save the new one), signs in the app (Passkey.java) and hands the answer back.
 * Nothing is kept here between requests. CAP SECURITY's own requests are never answered.
 */
@RequiresApi(34)
public final class CapCredentialService extends CredentialProviderService {
    static final String TAG = "cap-passkey";

    private boolean own(CallingAppInfo info) {
        return info != null && getPackageName().equals(info.getPackageName());
    }

    private PendingIntent open(String action, int code) {
        Intent i = new Intent(this, PasskeyActivity.class).setAction(action);
        // Credential Manager adds the request to this intent when it starts the activity: it must be mutable
        return PendingIntent.getActivity(this, code, i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
    }

    @Override
    public void onBeginGetCredentialRequest(@NonNull BeginGetCredentialRequest request, @NonNull CancellationSignal cancel,
                                            @NonNull OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> callback) {
        BeginGetCredentialResponse.Builder b = new BeginGetCredentialResponse.Builder();
        if (own(request.getCallingAppInfo())) {
            callback.onResult(b.build());
            return;
        }
        int n = 0;
        for (BeginGetCredentialOption o : request.getBeginGetCredentialOptions()) {
            if (!(o instanceof BeginGetPublicKeyCredentialOption)) continue; // passwords: the autofill service
            b.addCredentialEntry(new PublicKeyCredentialEntry.Builder(this, getString(R.string.passkey_entry), open(PasskeyActivity.GET, 0x1660_0000 + n), (BeginGetPublicKeyCredentialOption) o)
                .setDisplayName(getString(R.string.passkey_entry_sub))
                .build());
            n++;
        }
        Log.i(TAG, "begin get: " + n + " passkey option(s)");
        callback.onResult(b.build());
    }

    @Override
    public void onBeginCreateCredentialRequest(@NonNull BeginCreateCredentialRequest request, @NonNull CancellationSignal cancel,
                                               @NonNull OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> callback) {
        BeginCreateCredentialResponse.Builder b = new BeginCreateCredentialResponse.Builder();
        if (request instanceof BeginCreatePublicKeyCredentialRequest && !own(request.getCallingAppInfo())) {
            b.addCreateEntry(new CreateEntry.Builder(getString(R.string.passkey_save_to), open(PasskeyActivity.CREATE, 0x1660_1000))
                .setDescription(getString(R.string.passkey_save_desc))
                .build());
            Log.i(TAG, "begin create: offered the vault");
        }
        callback.onResult(b.build());
    }

    @Override
    public void onClearCredentialStateRequest(@NonNull ProviderClearCredentialStateRequest request, @NonNull CancellationSignal cancel,
                                              @NonNull OutcomeReceiver<Void, ClearCredentialException> callback) {
        callback.onResult(null); // nothing is kept between requests
    }
}
