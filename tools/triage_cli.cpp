#include "triage.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <cstdio>

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QStringList args = app.arguments().mid(1);

    if (args.size() < 2) {
        std::fprintf(stderr, "Использование: %s <отчёт.html> <файл1> [файл2 ...]\n", argv[0]);
        return 2;
    }

    const QString outPath = args.takeFirst();
    QString cards;

    for (const QString &path : args) {
        const Triage::TriageReport rep = Triage::analyzeFile(path);
        if (!rep.error.isEmpty()) {
            std::printf("[ошибка] %s: %s\n", qPrintable(path), qPrintable(rep.error));
        } else {
            std::printf("%s -> балл %d (%s)\n", qPrintable(path), rep.riskScore, qPrintable(rep.riskLevel));
        }
        cards += Triage::toHtml(rep);
        cards += QStringLiteral("<hr color=\"#2f4a80\">");
    }

    const QString doc = QStringLiteral(
                            "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                            "<title>Malwhipper — паспорта риска</title></head>"
                            "<body style=\"background:#10192e;font-family:'Segoe UI',Arial,sans-serif;padding:24px;\">"
                            "<h1 style=\"color:#e8eefc\">Malwhipper — паспорта риска</h1>"
                            "%1"
                            "<p style=\"color:#8fa0c8\">Сформировано %2 утилитой triage_cli</p>"
                            "</body></html>")
                            .arg(cards, QDateTime::currentDateTime().toString(QStringLiteral("dd.MM.yyyy hh:mm:ss")));

    QFile out(outPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        std::fprintf(stderr, "Не удалось записать отчёт: %s\n", qPrintable(outPath));
        return 1;
    }
    out.write(doc.toUtf8());
    out.close();
    std::printf("Отчёт сохранён: %s\n", qPrintable(outPath));
    return 0;
}