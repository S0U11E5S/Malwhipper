#ifndef TRIAGE_H
#define TRIAGE_H

#include <QByteArray>
#include <QList>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QtGlobal>

namespace Triage {

struct SectionInfo {
    QString name;
    quint32 rawSize = 0;
    quint32 rawOffset = 0;
    double entropy = 0.0;
    bool suspiciousName = false;
};

struct TriageReport {
    QString filePath;
    QString fileName;
    qint64  fileSize = 0;
    bool truncated = false;
    QString sha256;
    QString fileType;
    bool isExecutable = false;

    double entropyOverall = 0.0;
    QList<SectionInfo> sections;

    bool packerSuspected = false;
    QStringList packerHints;

    QStringList suspiciousApis;
    QStringList urls;
    QStringList ips;
    QStringList emails;
    QStringList registryKeys;

    int staticScore = 0;
    QStringList staticBreakdown;

    QString clamVerdict;
    QString bazaarVerdict;
    QString bazaarSignature;

    int riskScore = 0;
    QString riskLevel;
    QStringList scoreBreakdown;
    QString error;
};

double shannonEntropy(const QByteArray &data);
TriageReport analyzeFile(const QString &path, const QString &clamVerdict = QString(), const QString &bazaarVerdict = QString());
void finalize(TriageReport &report);
QString toHtml(const TriageReport &report);

}

Q_DECLARE_METATYPE(Triage::TriageReport)

#endif // TRIAGE_H
