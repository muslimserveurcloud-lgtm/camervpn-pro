# --- Moteur Xray (gomobile) ---
-keep class libv2ray.** { *; }
-keep class go.** { *; }
# --- hev-socks5-tunnel : la classe JNI est cherchée par son nom ---
-keep class com.camervpn.com.vpn.TProxyService { *; }
# --- JSch ---
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**
-dontwarn org.ietf.jgss.**
-dontwarn org.bouncycastle.**
-dontwarn org.newsclub.**
-dontwarn com.sun.jna.**
-dontwarn org.slf4j.**
-dontwarn org.apache.logging.**
# --- Flutter ---
-keep class io.flutter.** { *; }
-dontwarn io.flutter.embedding.**
-dontwarn com.google.android.play.core.**
