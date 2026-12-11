# R8 rules for the release build of CAP SECURITY for Android (audit T-37).
# The default rules (proguard-android-optimize.txt) and the consumer rules that ship inside
# Google Play Billing and androidx.webkit cover those libraries; these keep what the app itself
# reaches by name or through the WebView.

# The store bridge: WebView calls onPostMessage through the androidx.webkit interface.
-keep class com.caplogue.capsecurity.StoreBridge { *; }
-keep class * implements androidx.webkit.WebViewCompat$WebMessageListener { *; }

# Google Play Billing (AIDL and the classes the Play Store app talks to).
-keep class com.android.billingclient.api.** { *; }
-keep class com.android.vending.billing.** { *; }

# The vault check reads the bundle's file list and hashes; keep its names readable in crash reports.
-keep class com.caplogue.capsecurity.Bundle { *; }
-keep class com.caplogue.capsecurity.Bundle$* { *; }

# Line numbers in stack traces (Play Console de-obfuscates with the mapping file).
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
