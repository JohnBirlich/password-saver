# password-saver

Offline password manager for Android 8.0+. English and Russian (follows the phone's language).

Офлайн-менеджер паролей для Android 8.0+. Русский и английский (по языку телефона).

## Security
- Vault encrypted with AES-256-GCM; key derived with PBKDF2-HMAC-SHA256 (600,000 iterations)
- No internet permission, system backup disabled, screenshots blocked, locks when you leave the app
- A forgotten master password cannot be recovered
- Not independently audited. Uninstalling deletes your data.

## Import and export
CSV from Edge, Chrome, Firefox or Bitwarden. Exported CSV files are **not encrypted**; delete them after use.

## Build
Run `gradle assembleDebug` (JDK 17, Gradle 8.11.1, Android SDK 35) or open in Android Studio.
GitHub Actions also builds a debug APK on every push.
