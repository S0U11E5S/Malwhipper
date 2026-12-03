#include "triagedialog.h"
#include "triage.h"

#include <QDateTime>
#include <QDesktopServices>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QTextBrowser>
#include <QThreadPool>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

namespace {

const QByteArray kMbAuthKey = "";

}

TriageDialog::TriageDialog(const QStringList &paths, const QMap<QString, QString> &clamVerdicts, QWidget *parent)
    : QDialog(parent)
    , m_paths(paths)
    , m_clamVerdicts(clamVerdicts)
{
    setWindowTitle(QStringLiteral("Malwhipper — паспорт файла"));
    setMinimumSize(760, 560);
    resize(880, 660);
    setStyleSheet(QStringLiteral(
        "QDialog { background: #10192e; }"
        "QLabel { color: #d0d9ef; font-size: 13px; }"
        "QTextBrowser { background: rgba(16, 25, 46, 235); color: #d0d9ef;"
        "border: 1px solid #2f4a80; border-radius: 6px; padding: 6px; }"
        "QPushButton { background: #20325c; color: #e8eefc; border: 1px solid #2f4a80;"
        "border-radius: 6px; padding: 8px 16px; font-size: 13px; font-weight: 600; }"
        "QPushButton:hover { background: #2b4379; border-color: #4a6bb3; }"
        "QPushButton:pressed { background: #16223f; }"
        "QPushButton:disabled{ background: #1a2542; color: #6a7899; border-color: #2a3a5c; }"));

    m_net = new QNetworkAccessManager(this);

    auto *layout = new QVBoxLayout(this);
    layout->setSpacing(8);

    m_status = new QLabel(tr("Анализ файлов…"), this);
    layout->addWidget(m_status);

    m_browser = new QTextBrowser(this);
    m_browser->setOpenExternalLinks(true);
    layout->addWidget(m_browser, 1);

    auto *buttons = new QHBoxLayout;
    m_btnBazaar = new QPushButton(tr("Проверить в MalwareBazaar"), this);
    m_btnExport = new QPushButton(tr("Экспорт HTML"), this);
    auto *btnClose = new QPushButton(tr("Закрыть"), this);
    buttons->addWidget(m_btnBazaar);
    buttons->addWidget(m_btnExport);
    buttons->addStretch(1);
    buttons->addWidget(btnClose);
    layout->addLayout(buttons);

    m_btnBazaar->setEnabled(false);
    m_btnExport->setEnabled(false);
    connect(m_btnBazaar, &QPushButton::clicked, this, &TriageDialog::onCheckBazaar);
    connect(m_btnExport, &QPushButton::clicked, this, &TriageDialog::onExport);
    connect(btnClose, &QPushButton::clicked, this, &QDialog::close);

    if (m_paths.isEmpty()) {
        QTimer::singleShot(0, this, &QDialog::close);
        return;
    }

    m_status->setText(QStringLiteral("Анализ файлов: 0 из %1").arg(m_paths.size()));
    for (const QString &p : m_paths)
        QThreadPool::globalInstance()->start(new TriageTask(this, p, m_clamVerdicts.value(p)));
}

void TriageDialog::onTaskDone(const Triage::TriageReport &report)
{
    m_reports.append(report);
    ++m_done;

    if (m_done < m_paths.size()) {
        m_status->setText(QStringLiteral("Анализ файлов: %1 из %2").arg(m_done).arg(m_paths.size()));
        return;
    }

    QList<Triage::TriageReport> ordered;
    ordered.reserve(m_reports.size());
    for (const QString &p : m_paths) for (const Triage::TriageReport &r : m_reports) if (r.filePath == p) { ordered.append(r); break; }
    m_reports = ordered;

    m_status->setText(QStringLiteral("Готово: построено паспортов — %1").arg(m_reports.size()));
    render();
    m_btnExport->setEnabled(true);
    m_btnBazaar->setEnabled(true);
}

void TriageDialog::render()
{
    QString body;
    const int total = m_reports.size();
    for (int i = 0; i < total; ++i) {
        body += QStringLiteral("<p><font color=\"#8fa0c8\">Паспорт %1 из %2</font></p>").arg(i + 1).arg(total);
        body += Triage::toHtml(m_reports[i]);
        if (i + 1 < total) body += QStringLiteral("<hr color=\"#2f4a80\">");
    }
    m_renderedHtml = body;
    m_browser->setHtml(body.isEmpty()
        ? QStringLiteral("<font color=\"#8fa0c8\">Нет данных</font>")
        : body);
}

void TriageDialog::onCheckBazaar()
{
    if (m_bazaarBusy) return;

    m_bazaarQueue.clear();
    for (int i = 0; i < m_reports.size(); ++i)
        if (m_reports[i].error.isEmpty() && !m_reports[i].sha256.isEmpty()
            && m_reports[i].bazaarVerdict.isEmpty())
            m_bazaarQueue.append(i);

    if (m_bazaarQueue.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("MalwareBazaar"), QStringLiteral("Проверять нечего: вердикты уже получены " "или хеши недоступны."));
        return;
    }

    m_bazaarBusy = true;
    m_btnBazaar->setEnabled(false);
    postNextBazaar();
}

void TriageDialog::postNextBazaar()
{
    if (m_bazaarQueue.isEmpty()) {
        m_bazaarBusy = false;
        m_btnBazaar->setEnabled(true);
        render();
        m_status->setText(QStringLiteral("Проверка MalwareBazaar завершена"));
        return;
    }

    const int idx = m_bazaarQueue.takeFirst();
    m_status->setText(QStringLiteral("Проверка MalwareBazaar: осталось %1").arg(m_bazaarQueue.size() + 1));

    QNetworkRequest request(QUrl(QStringLiteral("https://mb-api.abuse.ch/api/v1/")));
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");
    if (!kMbAuthKey.isEmpty()) request.setRawHeader("Auth-Key", kMbAuthKey);

    QNetworkReply *reply = m_net->post(request, "query=get_info&hash=" + m_reports[idx].sha256.toUtf8());
    connect(reply, &QNetworkReply::finished, this, [this, reply, idx]() {
        const QByteArray data = reply->readAll();
        const bool netOk = (reply->error() == QNetworkReply::NoError);
        const QString errText = reply->errorString();
        reply->deleteLater();

        if (netOk) {
            QJsonParseError parseError{};
            const QJsonDocument doc = QJsonDocument::fromJson(data, &parseError);
            if (parseError.error == QJsonParseError::NoError) {
                const QJsonObject obj = doc.object();
                const QString status = obj.value(QStringLiteral("query_status")).toString();
                const QJsonArray arr = obj.value(QStringLiteral("data")).toArray();
                if (status == QLatin1String("ok") && !arr.isEmpty()) {
                    m_reports[idx].bazaarVerdict = QStringLiteral("malicious");
                    m_reports[idx].bazaarSignature = arr.first().toObject().value(QStringLiteral("signature")).toString();
                    Triage::finalize(m_reports[idx]);
                } else if (status == QLatin1String("hash_not_found")) {
                    m_reports[idx].bazaarVerdict = QStringLiteral("clean");
                    Triage::finalize(m_reports[idx]);
                } else { m_status->setText(QStringLiteral("MalwareBazaar: ответ %1 — вердикт не присвоен").arg(status)); }
            }
        } else { m_status->setText(QStringLiteral("Ошибка запроса к MalwareBazaar: %1").arg(errText)); }
        postNextBazaar();
    });
}

void TriageDialog::onExport()
{
    if (m_renderedHtml.isEmpty()) return;
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Экспорт паспорта риска"), QStringLiteral("passport.html"), QStringLiteral("HTML (*.html)"));
    if (path.isEmpty()) return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, QStringLiteral("Экспорт"), QStringLiteral("Не удалось записать файл: %1").arg(file.errorString()));
        return;
    }

    const QString doc = QStringLiteral(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        "<title>Malwhipper — паспорт риска файла</title></head>"
        "<body style=\"background:#10192e;font-family:'Segoe UI',Arial,sans-serif;padding:24px;\">"
        "%1"
        "<p style=\"color:#8fa0c8\">Malwhipper — модуль статического анализа; сформировано %2</p>"
        "</body></html>").arg(m_renderedHtml, QDateTime::currentDateTime().toString(QStringLiteral("dd.MM.yyyy hh:mm:ss")));
    file.write(doc.toUtf8());
    file.close();

    if (QMessageBox::question(this, QStringLiteral("Экспорт"), QStringLiteral("Паспорт сохранён. Открыть в браузере?"),
        QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(path));
    }
}
