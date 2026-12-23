#pragma once
#include <QFile>
#include <QFileDevice>
#include <QSettings>
#include <QString>
#include <QUrl>

#ifndef Q_OS_WIN
#include <sys/stat.h>
#endif

namespace gui {

#ifdef Q_OS_WIN
// DPAPI (CryptProtectData): only this Windows account on this machine can reverse it.
// Defined in settings_dialog.cpp, to keep <windows.h> out of this header.
QByteArray protectSecret(const QString& secret);             // empty on failure
bool unprotectSecret(const QByteArray& blob, QString* secret);
#endif

// Persisted app settings (QSettings, HKCU\Software\voidwalk\voidwalk-gui on
// Windows, ~/.config/voidwalk/voidwalk-gui.conf on Linux/macOS).
// The AI chat pane is opt-in: it stays hidden and its toolbar toggle disabled
// until aiEnabled is set through the Settings dialog.
//
// Credential handling. The API key has two homes, in this order of precedence:
//
//   1. the VOIDWALK_AI_API_KEY environment variable — read at load(), marked
//      with aiKeyFromEnv, and never written back to disk;
//   2. QSettings. On Windows encrypted with DPAPI (ai/apiKeyProtected); a
//      plaintext key saved by an older build is encrypted the first time it is
//      loaded. Elsewhere still plaintext, readable by anything running as this
//      user: a keyring would be a new dependency. There save() writes the file
//      owner-only from the moment it exists.
//
// Neither keeps a key while the AI pane is disabled.
struct AppSettings {
	QString theme = QStringLiteral("dark");                  // "dark" | "light"

	bool aiEnabled = false;
	QString aiApiKey;                                        // never logged, PasswordEcho in the dialog
	bool aiKeyFromEnv = false;                               // came from the environment: do not persist
	bool aiKeyUnreadable = false;                            // stored, but DPAPI would not give it back: keep it
	QString aiModel = QStringLiteral("claude-sonnet-5-6");
	QString aiEndpoint = QStringLiteral("https://api.anthropic.com/v1/messages");
	int aiContextLines = 200;                                // disassembly lines sent as context

	// The environment variable that overrides (and keeps off disk) the stored key.
	static constexpr const char* kApiKeyEnvVar = "VOIDWALK_AI_API_KEY";

	// https anywhere; plain http only to this machine, since the key goes with every
	// request. No "user@host": it reads as one host and goes to another.
	static bool endpointAllowed(const QString& endpoint) {
		const QUrl url(endpoint, QUrl::StrictMode);
		if (!url.isValid() || url.host().isEmpty() || !url.userInfo().isEmpty()) return false;
		if (url.scheme() == QLatin1String("https")) return true;
		const QString host = url.host();
		return url.scheme() == QLatin1String("http") && (host == QLatin1String("localhost")
			|| host == QLatin1String("127.0.0.1") || host == QLatin1String("::1"));
	}

	// Where the plaintext store lives, for the warning the dialog shows. Empty on
	// platforms where the backend is not a file (the Windows registry).
	static QString storeLocation() {
		QSettings s(QStringLiteral("voidwalk"), QStringLiteral("voidwalk-gui"));
#ifdef Q_OS_WIN
		return QString();
#else
		return s.fileName();
#endif
	}

	static AppSettings load() {
		QSettings s(QStringLiteral("voidwalk"), QStringLiteral("voidwalk-gui"));
		AppSettings a;
		a.theme = s.value(QStringLiteral("ui/theme"), a.theme).toString();
		a.aiEnabled = s.value(QStringLiteral("ai/enabled"), a.aiEnabled).toBool();
		a.aiApiKey = s.value(QStringLiteral("ai/apiKey")).toString();
#ifdef Q_OS_WIN
		if (!a.aiApiKey.isEmpty()) {
			storeKey(s, a.aiApiKey);   // saved by an older build: encrypt it where it lies
		}
		else {
			const QByteArray blob = QByteArray::fromBase64(s.value(QStringLiteral("ai/apiKeyProtected")).toByteArray());
			if (!blob.isEmpty()) a.aiKeyUnreadable = !unprotectSecret(blob, &a.aiApiKey);
		}
#endif
		const QString model = s.value(QStringLiteral("ai/model"), a.aiModel).toString();
		// The old default, which save() wrote out whether or not anyone chose it.
		if (model != QLatin1String("claude-sonnet-5")) a.aiModel = model;
		a.aiEndpoint = s.value(QStringLiteral("ai/endpoint"), a.aiEndpoint).toString();
		a.aiContextLines = s.value(QStringLiteral("ai/contextLines"), a.aiContextLines).toInt();

		// The environment wins over the stored copy, and never becomes one.
		const QString envKey = qEnvironmentVariable(kApiKeyEnvVar);
		if (!envKey.isEmpty()) {
			a.aiApiKey = envKey;
			a.aiKeyFromEnv = true;
		}
		return a;
	}

	void save() const {
#ifndef Q_OS_WIN
		// QSettings writes a temp file and renames it over the old one; under the
		// usual 022 umask that file is world-readable until the chmod below. 077
		// makes it owner-only from creation.
		const mode_t oldMask = ::umask(077);
#endif
		QSettings s(QStringLiteral("voidwalk"), QStringLiteral("voidwalk-gui"));
		s.setValue(QStringLiteral("ui/theme"), theme);
		s.setValue(QStringLiteral("ai/enabled"), aiEnabled);
		// A key supplied through the environment is not ours to persist: writing it
		// out would defeat the whole point of putting it there. Clear any stored
		// copy at the same time, so setting the variable once also cleans up a key
		// saved before it existed. Nor is a key kept for a pane that is turned off.
		if (aiKeyFromEnv || !aiEnabled || (aiApiKey.isEmpty() && !aiKeyUnreadable)) {
			s.remove(QStringLiteral("ai/apiKey"));
			s.remove(QStringLiteral("ai/apiKeyProtected"));
		}
		else if (!aiApiKey.isEmpty()) {
			storeKey(s, aiApiKey);
		}
		s.setValue(QStringLiteral("ai/model"), aiModel);
		s.setValue(QStringLiteral("ai/endpoint"), aiEndpoint);
		s.setValue(QStringLiteral("ai/contextLines"), aiContextLines);
		s.sync(); // the file has to exist before its permissions can be set
		restrictStorePermissions(s);
#ifndef Q_OS_WIN
		::umask(oldMask);
#endif
	}

private:
	// Writes the key the way this platform stores it. On Windows the plaintext value
	// goes only once the encrypted one is proven to read back, so a failure keeps
	// whatever was stored before.
	static void storeKey(QSettings& s, const QString& key) {
#ifdef Q_OS_WIN
		const QByteArray blob = protectSecret(key);
		QString back;
		if (blob.isEmpty() || !unprotectSecret(blob, &back) || back != key) return;
		s.setValue(QStringLiteral("ai/apiKeyProtected"), blob.toBase64());
		s.remove(QStringLiteral("ai/apiKey"));
#else
		s.setValue(QStringLiteral("ai/apiKey"), key);
#endif
	}

	// A settings file written by an older build may still be 0644. Narrow it to the
	// owner. No-op on Windows, where the backend is the registry and the ACL
	// already follows HKCU.
	static void restrictStorePermissions(const QSettings& s) {
#ifdef Q_OS_WIN
		Q_UNUSED(s);
#else
		const QString path = s.fileName();
		if (path.isEmpty() || !QFile::exists(path)) return;
		QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
	}
};

} // namespace gui

