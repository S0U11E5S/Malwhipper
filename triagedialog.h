#ifndef TRIAGEDIALOG_H
#define TRIAGEDIALOG_H

#include <QDialog>
#include <QList>
#include <QMap>
#include <QPointer>
#include <QRunnable>
#include <QStringList>
#include <QVector>

#include "triage.h"

class QLabel;
class QPushButton;
class QTextBrowser;
class QNetworkAccessManager;

class TriageDialog : public QDialog
{
    Q_OBJECT
public:
    explicit TriageDialog(const QStringList &paths, const QMap<QString, QString> &clamVerdicts, QWidget *parent = nullptr);

public slots:
    void onTaskDone(const Triage::TriageReport &report);

private slots:
    void onCheckBazaar();
    void onExport();

private:
    void postNextBazaar();
    void render();

    QStringList m_paths;
    QMap<QString, QString> m_clamVerdicts;
    QList<Triage::TriageReport> m_reports;
    QVector<int> m_bazaarQueue;
    int m_done = 0;
    bool m_bazaarBusy = false;
    QString m_renderedHtml;

    QTextBrowser *m_browser = nullptr;
    QLabel *m_status = nullptr;
    QPushButton *m_btnBazaar = nullptr;
    QPushButton *m_btnExport = nullptr;
    QNetworkAccessManager *m_net = nullptr;
};

class TriageTask : public QRunnable
{
public:
    TriageTask(TriageDialog *owner, const QString &path, const QString &clamVerdict)
        : mOwner(owner), mPath(path), mClamVerdict(clamVerdict)
    { setAutoDelete(true); }

    void run() override
    {
        const Triage::TriageReport report = Triage::analyzeFile(mPath, mClamVerdict);
        QPointer<TriageDialog> guard(mOwner);
        QMetaObject::invokeMethod(mOwner, [guard, report]() {
            if (guard) guard->onTaskDone(report);
        }, Qt::QueuedConnection);
    }

private:
    TriageDialog *mOwner;
    QString mPath;
    QString mClamVerdict;
};

#endif // TRIAGEDIALOG_H
