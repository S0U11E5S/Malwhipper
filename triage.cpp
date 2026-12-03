#include "triage.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QtEndian>
#include <algorithm>
#include <cmath>
#include <cstring>

namespace Triage {

double shannonEntropy(const QByteArray &data)
{
    if (data.isEmpty()) return 0.0;

    double freq[256] = { 0.0 };
    const uchar *p = reinterpret_cast<const uchar *>(data.constData());
    const int n = int(data.size());
    for (int i = 0; i < n; ++i) ++freq[p[i]];

    const double total = double(n);
    double h = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (freq[i] <= 0.0) continue;
        const double pr = freq[i] / total;
        h -= pr * std::log2(pr);
    }
    return h;
}

}
namespace {

constexpr qint64 kMaxAnalyzeBytes = 64 * 1024 * 1024;
constexpr qint64 kMaxSectionBytes = 16 * 1024 * 1024;
constexpr int kMaxStrings = 600;
constexpr int kMaxIocItems = 50;
constexpr int kMinStringLen = 6;

const char *const kPackerNames[] = {
    "upx", "aspack", "adata", "themida", "vmp", "nspack", "petite",
    "upack", "mpress", "fsg", "mew", "pecompact"
};

const char *const kSuspiciousApis[] = {
    "VirtualAllocEx", "VirtualAlloc", "VirtualProtect",
    "WriteProcessMemory", "ReadProcessMemory",
    "CreateRemoteThread", "SetWindowsHookEx",
    "GetAsyncKeyState", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "RegSetValueEx", "RegSetValue",
    "URLDownloadToFile", "WinExec", "ShellExecute", "CreateProcess",
    "InternetOpen", "WSASocket"
};

const QRegularExpression kUrlRe(
    QStringLiteral("(https?://[A-Za-z0-9\\-._~:/?#@!$&'()*+,;=%]{4,})"));
const QRegularExpression kIpRe(
    QStringLiteral("\\b((?:\\d{1,3}\\.){3}\\d{1,3})\\b"));
const QRegularExpression kEmailRe(
    QStringLiteral("\\b([A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,})\\b"));
const QRegularExpression kRegRe(
    QStringLiteral("((?:HKLM|HKCU|HKEY_[A-Z_]+)\\\\[A-Za-z0-9_\\\\. ]{3,})"),
    QRegularExpression::CaseInsensitiveOption);

QString humanSize(qint64 bytes)
{
    if (bytes < 1024) return QString::number(bytes) + QStringLiteral(" Б");
    if (bytes < 1024 * 1024)
        return QString::number(double(bytes) / 1024.0, 'f', 1) + QStringLiteral(" КБ");
    if (bytes < 1024LL * 1024 * 1024)
        return QString::number(double(bytes) / (1024.0 * 1024.0), 'f', 1) + QStringLiteral(" МБ");
    return QString::number(double(bytes) / (1024.0 * 1024.0 * 1024.0), 'f', 2) + QStringLiteral(" ГБ");
}

QString detectType(const QByteArray &head, bool &isExecutable)
{
    isExecutable = false;
    if (head.size() >= 2 && head[0] == 'M' && head[1] == 'Z') {
        isExecutable = true;
        return QStringLiteral("PE — исполняемый файл Windows");
    }
    if (head.startsWith("\x7f" "ELF")) {
        isExecutable = true;
        return QStringLiteral("ELF — исполняемый файл Linux/Unix");
    }
    if (head.startsWith("PK\x03\x04")) return QStringLiteral("ZIP-архив (в т.ч. docx/xlsx/jar/apk)");
    if (head.startsWith("Rar!\x1a\x07")) return QStringLiteral("RAR-архив");
    if (head.startsWith("7z\xbc\xaf\x27\x1c")) return QStringLiteral("7z-архив");
    if (head.startsWith("%PDF-")) return QStringLiteral("PDF-документ");
    if (head.startsWith("\x89PNG")) return QStringLiteral("PNG-изображение");
    if (head.startsWith("\xff\xd8\xff")) return QStringLiteral("JPEG-изображение");
    if (head.startsWith("GIF8")) return QStringLiteral("GIF-изображение");
    if (head.startsWith("#!")) {
        isExecutable = true;
        return QStringLiteral("Скрипт (shebang)");
    }
    return QStringLiteral("Данные (формат по magic-байтам не определён)");
}

QString sha256OfFile(QFile &file)
{
    if (!file.seek(0)) return QString();
    QCryptographicHash hash(QCryptographicHash::Sha256);
    char buf[65536];
    qint64 n = 0;
    while ((n = file.read(buf, sizeof(buf))) > 0)
        hash.addData(buf, int(n));
    file.seek(0);
    if (n < 0) return QString();
    return QString::fromLatin1(hash.result().toHex());
}

bool isPackerName(const QString &name)
{
    const QString low = name.toLower();
    for (const char *frag : kPackerNames) if (low.contains(QLatin1String(frag))) return true;
    return false;
}

void readEntropySlice(QFile &file, qint64 offset, qint64 size, double &out)
{
    if (size <= 0 || offset < 0) return;
    const qint64 toRead = qMin<qint64>(size, kMaxSectionBytes);
    if (!file.seek(offset)) return;
    const QByteArray slice = file.read(toRead);
    out = Triage::shannonEntropy(slice);
}

void collectStrings(const QByteArray &data, QStringList &ascii, QStringList &utf16)
{
    ascii.clear();
    utf16.clear();
    const int n = int(data.size());
    const uchar *p = reinterpret_cast<const uchar *>(data.constData());

    int run = -1;
    for (int i = 0; i <= n; ++i) {
        const bool ok = (i < n) && p[i] >= 0x20 && p[i] <= 0x7e;
        if (ok) { if (run < 0) run = i; continue; }
        if (run >= 0 && i - run >= kMinStringLen && ascii.size() < kMaxStrings)
            ascii.append(QString::fromLatin1(reinterpret_cast<const char *>(p + run), i - run));
        run = -1;
    }

    run = -1;
    for (int i = 0; i + 1 < n; i += 2) {
        const bool ok = p[i] >= 0x20 && p[i] <= 0x7e && p[i + 1] == 0x00;
        if (ok) { if (run < 0) run = i; continue; }
        if (run >= 0 && (i - run) / 2 >= kMinStringLen && utf16.size() < kMaxStrings) {
            QByteArray squeezed;
            squeezed.reserve((i - run) / 2);
            for (int j = run; j < i; j += 2) squeezed.append(char(p[j]));
            utf16.append(QString::fromLatin1(squeezed));
        }
        run = -1;
    }
}

void collectIocs(const QStringList &strings, Triage::TriageReport &rep)
{
    QSet<QString> urls, ips, emails, regs, apis;
    for (const QString &s : strings) {
        auto m = kUrlRe.globalMatch(s);
        while (m.hasNext() && urls.size() < kMaxIocItems) urls.insert(m.next().captured(1));
        m = kIpRe.globalMatch(s);
        while (m.hasNext() && ips.size() < kMaxIocItems) ips.insert(m.next().captured(1));
        m = kEmailRe.globalMatch(s);
        while (m.hasNext() && emails.size() < kMaxIocItems) emails.insert(m.next().captured(1));
        m = kRegRe.globalMatch(s);
        while (m.hasNext() && regs.size() < kMaxIocItems) regs.insert(m.next().captured(1));
        for (const char *api : kSuspiciousApis) if (s.contains(QLatin1String(api), Qt::CaseInsensitive)) apis.insert(QLatin1String(api));
    }

    rep.urls = urls.values();
    std::sort(rep.urls.begin(), rep.urls.end());
    rep.ips = ips.values();
    std::sort(rep.ips.begin(), rep.ips.end());
    rep.emails = emails.values();
    std::sort(rep.emails.begin(), rep.emails.end());
    rep.registryKeys = regs.values();
    std::sort(rep.registryKeys.begin(), rep.registryKeys.end());
    rep.suspiciousApis = apis.values();
    std::sort(rep.suspiciousApis.begin(), rep.suspiciousApis.end());
}

bool parsePe(QFile &file, const QByteArray &head, qint64 fileSize, Triage::TriageReport &rep)
{
    if (head.size() < 0x40) return false;
    const uchar *h = reinterpret_cast<const uchar *>(head.constData());

    const quint32 eLfaNew = qFromLittleEndian<quint32>(h + 0x3C);
    if (eLfaNew < 0x40 || eLfaNew > quint32(head.size()) || eLfaNew + 24 > quint32(head.size())) return false;
    if (qFromLittleEndian<quint32>(h + eLfaNew) != 0x00004550u) return false;

    const quint16 machine = qFromLittleEndian<quint16>(h + eLfaNew + 4);
    quint16 numSections = qFromLittleEndian<quint16>(h + eLfaNew + 6);
    const quint16  sizeOpt = qFromLittleEndian<quint16>(h + eLfaNew + 20);

    QString arch = QStringLiteral("неизвестная архитектура");
    switch (machine) {
    case 0x014c: arch = QStringLiteral("x86"); break;
    case 0x8664: arch = QStringLiteral("x86-64"); break;
    case 0x01c4: arch = QStringLiteral("ARM"); break;
    case 0xAA64: arch = QStringLiteral("ARM64"); break;
    }

    QString peKind = QStringLiteral("PE32");
    if (sizeOpt >= 2) {
        const quint16 optMagic = qFromLittleEndian<quint16>(h + eLfaNew + 24);
        if (optMagic == 0x020B) peKind = QStringLiteral("PE32+");
    }
    if (numSections > 128) numSections = 128;

    rep.fileType = QStringLiteral("%1 (%2), секций: %3").arg(peKind, arch).arg(numSections);

    const quint32 secTable = eLfaNew + 24 + quint32(sizeOpt);
    int highEntropySections = 0;

    for (quint16 i = 0; i < numSections; ++i) {
        const quint32 off = secTable + quint32(i) * 40u;
        if (off + 40u > quint32(head.size())) break;

        Triage::SectionInfo s;
        char name8[8];
        memcpy(name8, h + off, 8);
        int nameLen = 0;
        while (nameLen < 8 && name8[nameLen] != '\0') ++nameLen;
        s.name = QString::fromLatin1(name8, nameLen);
        s.rawSize   = qFromLittleEndian<quint32>(h + off + 16);
        s.rawOffset = qFromLittleEndian<quint32>(h + off + 20);
        s.suspiciousName = isPackerName(s.name);

        if (s.rawSize > 0 && s.rawOffset > 0 && quint64(s.rawOffset) < quint64(fileSize))
            readEntropySlice(file, qint64(s.rawOffset), qint64(s.rawSize), s.entropy);
        if (s.entropy >= 7.3 && s.rawSize >= 4096u) ++highEntropySections;
        if (s.suspiciousName && !rep.packerHints.contains(s.name)) rep.packerHints.append(s.name);
        rep.sections.append(s);
    }

    if (!rep.packerHints.isEmpty()) rep.packerSuspected = true;
    if (!rep.packerSuspected && highEntropySections >= 2 && rep.sections.size() >= 3)
        rep.packerSuspected = true;
    return true;
}

bool parseElf(QFile &file, const QByteArray &head, qint64 fileSize, Triage::TriageReport &rep)
{
    if (head.size() < 20) return false;
    const uchar *h = reinterpret_cast<const uchar *>(head.constData());
    if (h[5] != 1) return false;
    const bool is64 = (h[4] == 2);

    quint64 shOff = 0;
    quint16 shEnt = 0, shNum = 0, shStrIdx = 0;
    if (is64) {
        if (head.size() < 64) return false;
        shOff = qFromLittleEndian<quint64>(h + 40);
        shEnt = qFromLittleEndian<quint16>(h + 58);
        shNum = qFromLittleEndian<quint16>(h + 60);
        shStrIdx = qFromLittleEndian<quint16>(h + 62);
    } else {
        shOff = qFromLittleEndian<quint32>(h + 32);
        shEnt = qFromLittleEndian<quint16>(h + 46);
        shNum = qFromLittleEndian<quint16>(h + 48);
        shStrIdx = qFromLittleEndian<quint16>(h + 50);
    }

    QString arch = QStringLiteral("неизвестная архитектура");
    const quint16 machine = qFromLittleEndian<quint16>(h + 18);
    switch (machine) {
    case 0x03: arch = QStringLiteral("i386"); break;
    case 0x3E: arch = QStringLiteral("x86-64"); break;
    case 0xB7: arch = QStringLiteral("AArch64"); break;
    }

    if (shNum == 0 || shEnt > 256u || shEnt < (is64 ? 64u : 40u) ||
        shNum > 128u || shOff == 0 || quint64(shOff) >= quint64(fileSize))
        return false;

    rep.fileType = QStringLiteral("ELF%1 (%2), секций: %3").arg(is64 ? 64 : 32).arg(arch).arg(int(shNum));

    QByteArray shTable;
    file.seek(qint64(shOff));
    shTable = file.read(qint64(shNum) * qint64(shEnt));
    if (shTable.size() < int(shNum) * int(shEnt)) return false;

    QByteArray strTab;
    if (shStrIdx < shNum) {
        const uchar *sh = reinterpret_cast<const uchar *>(shTable.constData())
        + quint64(shStrIdx) * shEnt;
        const quint64 off  = is64 ? qFromLittleEndian<quint64>(sh + 24) : qFromLittleEndian<quint32>(sh + 16);
        const quint64 size = is64 ? qFromLittleEndian<quint64>(sh + 32) : qFromLittleEndian<quint32>(sh + 20);
        if (off > 0 && off < quint64(fileSize) && size > 0 && size <= (4u << 20)) {
            file.seek(qint64(off));
            strTab = file.read(qint64(size));
        }
    }

    const int shOffOff  = is64 ? 24 : 16;
    const int shSizeOff = is64 ? 32 : 20;
    int highEntropySections = 0;

    for (quint16 i = 0; i < shNum; ++i) {
        const uchar *sh = reinterpret_cast<const uchar *>(shTable.constData())
        + quint64(i) * shEnt;
        Triage::SectionInfo s;

        const quint32 nameIdx = qFromLittleEndian<quint32>(sh);
        const quint32 shType  = qFromLittleEndian<quint32>(sh + 4);
        const quint64 off  = is64 ? qFromLittleEndian<quint64>(sh + shOffOff) : qFromLittleEndian<quint32>(sh + shOffOff);
        const quint64 size = is64 ? qFromLittleEndian<quint64>(sh + shSizeOff) : qFromLittleEndian<quint32>(sh + shSizeOff);

        if (!strTab.isEmpty() && nameIdx < quint32(strTab.size())) {
            const char *base = strTab.constData() + nameIdx;
            const int maxLen = int(strTab.size()) - int(nameIdx);
            int len = 0;
            while (len < maxLen && base[len] != '\0') ++len;
            s.name = QString::fromLatin1(base, len);
        } else { s.name = QStringLiteral("секция %1").arg(i); }

        s.rawSize   = quint32(qMin<quint64>(size, 0xFFFFFFFFu));
        s.rawOffset = quint32(qMin<quint64>(off, 0xFFFFFFFFu));
        s.suspiciousName = isPackerName(s.name);

        if (shType != 8 && size > 0 && off > 0 && off < quint64(fileSize))
            readEntropySlice(file, qint64(off), qint64(qMin<quint64>(size, kMaxSectionBytes)), s.entropy);

        if (s.entropy >= 7.3 && s.rawSize >= 4096u) ++highEntropySections;
        if (s.suspiciousName && !rep.packerHints.contains(s.name)) rep.packerHints.append(s.name);
        rep.sections.append(s);
    }

    if (!rep.packerHints.isEmpty()) rep.packerSuspected = true;
    if (!rep.packerSuspected && highEntropySections >= 2 && rep.sections.size() >= 3)
        rep.packerSuspected = true;
    return true;
}

const char *colorForLevel(const QString &level)
{
    if (level == QLatin1String("Высокий")) return "#c62828";
    if (level == QLatin1String("Средний")) return "#FF8C00";
    return "#2E7D32";
}

const char *colorForEntropy(double e)
{
    if (e >= 7.3) return "#c62828";
    if (e >= 6.5) return "#FF8C00";
    return "#2E7D32";
}

QString joinCapped(const QStringList &list, int cap = 15)
{
    if (list.isEmpty()) return QStringLiteral("—");
    QString out = list.mid(0, cap).join(QStringLiteral(", "));
    if (list.size() > cap)
        out += QStringLiteral(" … и ещё %1").arg(list.size() - cap);
    return out;
}

}

namespace Triage {

TriageReport analyzeFile(const QString &path, const QString &clamVerdict, const QString &bazaarVerdict)
{
    TriageReport rep;
    rep.filePath = path;
    rep.fileName = QFileInfo(path).fileName();

    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) {
        rep.error = QStringLiteral("Файл не найден или недоступен");
        return rep;
    }
    rep.fileSize = fi.size();

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        rep.error = QStringLiteral("Не удалось открыть файл: %1").arg(file.errorString());
        return rep;
    }

    rep.sha256 = sha256OfFile(file);

    QByteArray head;
    if (rep.fileSize <= kMaxAnalyzeBytes) {
        head = file.read(kMaxAnalyzeBytes);
    } else {
        head = file.read(kMaxAnalyzeBytes);
        rep.truncated = true;
    }

    rep.fileType = detectType(head, rep.isExecutable);
    rep.entropyOverall = shannonEntropy(head);

    if (head.startsWith("MZ")) {
        parsePe(file, head, rep.fileSize, rep);
    } else if (head.startsWith("\x7f" "ELF")) {
        parseElf(file, head, rep.fileSize, rep);
    }

    QStringList ascii, utf16;
    collectStrings(head, ascii, utf16);
    collectIocs(ascii + utf16, rep);

    int score = 0;
    QStringList breakdown;

    if (rep.isExecutable) {
        score += 15;
        breakdown << QStringLiteral("+15: исполняемый формат (%1)").arg(rep.fileType);

        if (rep.entropyOverall > 7.5) {
            score += 25;
            breakdown << QStringLiteral("+25: энтропия файла %1 > 7.5 — упаковка, шифрование или сжатие кода").arg(QString::number(rep.entropyOverall, 'f', 2));
        } else if (rep.entropyOverall >= 7.0) {
            score += 15;
            breakdown << QStringLiteral("+15: повышенная энтропия файла %1 (7.0–7.5)").arg(QString::number(rep.entropyOverall, 'f', 2));
        }
    } else if (rep.entropyOverall >= 7.0) {
        breakdown << QStringLiteral("0: энтропия %1 высока, но файл не исполняемый — типично для сжатых данных, балл не начисляется").arg(QString::number(rep.entropyOverall, 'f', 2));
    }

    int sectionBonus = 0;
    QStringList hotSections;
    for (const SectionInfo &s : rep.sections) {
        if (s.entropy >= 7.3 && s.rawSize >= 4096u && sectionBonus < 20) {
            sectionBonus += 10;
            hotSections << QStringLiteral("%1 (энтропия %2)").arg(s.name, QString::number(s.entropy, 'f', 2));
        }
    }
    if (sectionBonus > 0) {
        score += sectionBonus;
        breakdown << QStringLiteral("+%1: секции с аномально высокой энтропией: %2").arg(sectionBonus).arg(hotSections.join(QStringLiteral(", ")));
    }

    if (rep.packerSuspected) {
        score += 25;
        breakdown << QStringLiteral("+25: признаки упаковщика/протектора (секции: %1)").arg(rep.packerHints.isEmpty()
            ? QStringLiteral("высокая энтропия большинства секций")
            : rep.packerHints.join(QStringLiteral(", ")));
    }

    if (rep.isExecutable && !rep.suspiciousApis.isEmpty()) {
        const int bonus = qMin(24, int(rep.suspiciousApis.size()) * 6);
        score += bonus;
        breakdown << QStringLiteral("+%1: подозрительные API-вызовы: %2").arg(bonus).arg(rep.suspiciousApis.join(QStringLiteral(", ")));
    }

    if (!rep.urls.isEmpty() || !rep.ips.isEmpty()) {
        score += 8;
        breakdown << QStringLiteral("+8: сетевые индикаторы в строках (URL: %1, IP: %2)").arg(rep.urls.size()).arg(rep.ips.size());
    }

    rep.staticScore = score;
    rep.staticBreakdown = breakdown;
    rep.clamVerdict = clamVerdict;
    rep.bazaarVerdict = bazaarVerdict;
    finalize(rep);
    return rep;
}

void finalize(TriageReport &rep)
{
    int score = rep.staticScore;
    QStringList breakdown = rep.staticBreakdown;

    if (!rep.clamVerdict.isEmpty()) {
        score += 30;
        breakdown << QStringLiteral("+30: вердикт ClamAV: %1").arg(rep.clamVerdict);
    }
    if (rep.bazaarVerdict.compare(QLatin1String("malicious"), Qt::CaseInsensitive) == 0) {
        score += 40;
        breakdown << QStringLiteral("+40: MalwareBazaar — файл известен как вредоносный");
    }

    rep.riskScore = qBound(0, score, 100);
    rep.scoreBreakdown = breakdown;
    rep.riskLevel = rep.riskScore < 25 ? QStringLiteral("Низкий")
        : rep.riskScore < 60 ? QStringLiteral("Средний")
        : QStringLiteral("Высокий");
}

QString toHtml(const TriageReport &rep)
{
    if (!rep.error.isEmpty()) {
        return QStringLiteral(
            "<table width=\"100%\" cellspacing=\"0\" cellpadding=\"4\">"
            "<tr><td bgcolor=\"#3a1a1a\"><font color=\"#ff6b6b\"><b>Паспорт недоступен: %1</b> (%2)</font></td></tr>"
            "</table>").arg(rep.error.toHtmlEscaped(), rep.fileName.toHtmlEscaped());
    }

    QString h;
    h += QStringLiteral("<table width=\"100%\" cellspacing=\"0\" cellpadding=\"4\">");
    h += QStringLiteral("<tr><td colspan=\"2\" bgcolor=\"#16223f\"><b><font color=\"#e8eefc\" size=\"4\">Паспорт файла: %1</font></b></td></tr>").arg(rep.fileName.toHtmlEscaped());

    auto row = [&h](const QString &label, const QString &valueHtml) {
        h += QStringLiteral("<tr><td width=\"220\" bgcolor=\"#10192e\"><font color=\"#8fa0c8\"><b>%1</b></font></td>"
            "<td bgcolor=\"#10192e\">%2</td></tr>").arg(label, valueHtml);
    };

    row(QStringLiteral("Путь"), QStringLiteral("<font color=\"#d0d9ef\">%1</font>").arg(rep.filePath.toHtmlEscaped()));
    row(QStringLiteral("Размер"), QStringLiteral("<font color=\"#d0d9ef\">%1%2</font>").arg(humanSize(rep.fileSize), rep.truncated ? QStringLiteral(" (проанализировано начало файла)") : QString()));
    row(QStringLiteral("SHA-256"), QStringLiteral("<font face=\"Consolas, 'Courier New', monospace\" color=\"#7BD900\">%1</font>").arg(rep.sha256.isEmpty() ? QStringLiteral("—") : rep.sha256));
    row(QStringLiteral("Тип"), QStringLiteral("<font color=\"#d0d9ef\">%1</font>").arg(rep.fileType.toHtmlEscaped()));
    row(QStringLiteral("Энтропия файла"), QStringLiteral("<font color=\"%1\">%2 / 8.00</font>").arg(colorForEntropy(rep.entropyOverall)).arg(QString::number(rep.entropyOverall, 'f', 3)));

    for (const SectionInfo &s : rep.sections) {
        const int pct = int(qBound(0.0, s.entropy / 8.0, 1.0) * 100.0);
        const QString bar = QStringLiteral("<table width=\"240\" cellspacing=\"0\" cellpadding=\"0\"><tr>"
            "<td width=\"%1%\" bgcolor=\"%2\">&nbsp;</td>"
            "<td width=\"%3%\" bgcolor=\"#20325c\">&nbsp;</td></tr></table>").arg(pct).arg(colorForEntropy(s.entropy)).arg(100 - pct);
        row(QStringLiteral("Секция «%1»").arg(s.name.toHtmlEscaped()), QStringLiteral("<font color=\"#d0d9ef\">%1, энтропия %2</font> %3").arg(humanSize(qint64(s.rawSize)), QString::number(s.entropy, 'f', 3), bar));
    }

    row(QStringLiteral("Признаки упаковщика"), rep.packerSuspected
        ? QStringLiteral("<font color=\"#c62828\"><b>да</b></font><font color=\"#d0d9ef\"> — %1</font>").arg(rep.packerHints.join(QStringLiteral(", ")).toHtmlEscaped())
        : QStringLiteral("<font color=\"#2E7D32\">нет</font>"));

    row(QStringLiteral("Подозрительные API"), QStringLiteral("<font color=\"%1\">%2</font>").arg(rep.suspiciousApis.isEmpty() ? "#2E7D32" : "#FF8C00").arg(joinCapped(rep.suspiciousApis).toHtmlEscaped()));
    row(QStringLiteral("URL в строках"), QStringLiteral("<font color=\"%1\">%2</font>").arg(rep.urls.isEmpty() ? "#2E7D32" : "#FF8C00").arg(joinCapped(rep.urls).toHtmlEscaped()));
    row(QStringLiteral("IP-адреса"), QStringLiteral("<font color=\"%1\">%2</font>").arg(rep.ips.isEmpty() ? "#2E7D32" : "#FF8C00").arg(joinCapped(rep.ips).toHtmlEscaped()));
    row(QStringLiteral("E-mail"), QStringLiteral("<font color=\"#d0d9ef\">%1</font>").arg(joinCapped(rep.emails).toHtmlEscaped()));
    row(QStringLiteral("Ключи реестра"), QStringLiteral("<font color=\"#d0d9ef\">%1</font>").arg(joinCapped(rep.registryKeys).toHtmlEscaped()));

    row(QStringLiteral("Вердикт ClamAV"), rep.clamVerdict.isEmpty()
        ? QStringLiteral("<font color=\"#2E7D32\">файл не помечен</font>")
        : QStringLiteral("<font color=\"#c62828\"><b>%1</b></font>").arg(rep.clamVerdict.toHtmlEscaped()));

    QString bazaar;
    if (rep.bazaarVerdict.compare(QLatin1String("malicious"), Qt::CaseInsensitive) == 0) {
        bazaar = QStringLiteral("<font color=\"#c62828\"><b>известен как вредоносный</b></font>%1").arg(rep.bazaarSignature.isEmpty()
            ? QString()
            : QStringLiteral(" — %1").arg(rep.bazaarSignature.toHtmlEscaped()));
    }
    else if (rep.bazaarVerdict.compare(QLatin1String("clean"), Qt::CaseInsensitive) == 0) { bazaar = QStringLiteral("<font color=\"#8fa0c8\">в базе не найден (возможно, новый файл)</font>"); }
    else {  bazaar = QStringLiteral("<font color=\"#8fa0c8\">не проверялся</font>"); }
    row(QStringLiteral("MalwareBazaar"), bazaar);

    h += QStringLiteral("<tr><td colspan=\"2\" bgcolor=\"#10192e\" align=\"center\">"
        "<font color=\"%1\" size=\"5\"><b>Балл риска: %2 / 100 — %3</b></font></td></tr>").arg(colorForLevel(rep.riskLevel)).arg(rep.riskScore).arg(rep.riskLevel);

    h += QStringLiteral("<tr><td colspan=\"2\" bgcolor=\"#10192e\">"
        "<font color=\"#8fa0c8\"><b>Разбивка балла</b></font><br>");
    for (const QString &item : rep.scoreBreakdown) {
        const bool bonus = item.startsWith(QLatin1Char('+'));
        h += QStringLiteral("<font color=\"%1\">&nbsp;&nbsp;%2</font><br>").arg(bonus ? "#FF8C00" : "#8fa0c8").arg(item.toHtmlEscaped());
    }
    h += QStringLiteral("</td></tr></table>");
    return h;
}

}