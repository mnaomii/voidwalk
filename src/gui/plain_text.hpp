#pragma once
#include <QString>

namespace gui {

// Text that came from outside (paths, error messages, model replies) made safe to
// show: control characters and bidi overrides become a visible "\uNNNN", so a file
// name cannot reorder or break the line it is printed in. Rich text is a separate
// matter: give the widget Qt::PlainText, or Qt::convertFromPlainText() for tooltips.
inline QString visibleText(const QString& text, bool keepNewlines = false) {
	QString out;
	out.reserve(text.size());
	for (const QChar c : text) {
		const char16_t u = c.unicode();
		const bool control = u < 0x20 || (u >= 0x7f && u <= 0x9f);
		const bool reorders = u == 0x061c || u == 0x200e || u == 0x200f || u == 0x2028 || u == 0x2029
			|| (u >= 0x202a && u <= 0x202e) || (u >= 0x2066 && u <= 0x2069);
		if ((control || reorders) && !(keepNewlines && u == u'\n'))
			out += QStringLiteral("\\u%1").arg(static_cast<uint>(u), 4, 16, QLatin1Char('0'));
		else
			out += c;
	}
	return out;
}

} // namespace gui
