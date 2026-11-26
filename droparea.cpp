#include "droparea.h"
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QUrl>
#include <QFileInfo>
#include <QLabel>
#include <QVBoxLayout>

DropArea::DropArea(QWidget *parent) : QFrame(parent) {
    setAcceptDrops(true);
    setFrameShape(QFrame::StyledPanel);
    setMinimumHeight(150);

    // Внутренняя подпись
    auto *layout = new QVBoxLayout(this);
    auto *label = new QLabel("Перетащите файл сюда\nили нажмите «Выбрать файл»", this);
    label->setAlignment(Qt::AlignCenter);
    label->setStyleSheet("color: #888; font-size: 14px;");
    layout->addWidget(label);

    setStyleSheet(
        "DropArea { border: 2px dashed #aaa; border-radius: 8px; background: #fafafa; }"
        );
}

void DropArea::setHighlighted(bool on) {
    if (on) {
        setStyleSheet(
            "DropArea { border: 2px dashed #2a82da; border-radius: 8px; background: #eaf4ff; }"
            );
    } else {
        setStyleSheet(
            "DropArea { border: 2px dashed #aaa; border-radius: 8px; background: #fafafa; }"
            );
    }
}

void DropArea::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasUrls()) {
        // Принимаем только первый локальный файл
        const auto urls = event->mimeData()->urls();
        if (!urls.isEmpty() && urls.first().isLocalFile()) {
            event->acceptProposedAction();
            setHighlighted(true);
            return;
        }
    }
    event->ignore();
}

void DropArea::dragLeaveEvent(QDragLeaveEvent *event) {
    setHighlighted(false);
    event->accept();
}

void DropArea::dropEvent(QDropEvent *event) {
    setHighlighted(false);
    if (!event->mimeData()->hasUrls()) {
        event->ignore();
        return;
    }

    const auto urls = event->mimeData()->urls();
    if (urls.isEmpty()) {
        event->ignore();
        return;
    }

    const QString path = urls.first().toLocalFile();
    QFileInfo fi(path);

    // Принимаем только файлы (не папки). Если нужны папки — уберите эту проверку.
    if (!fi.exists() || !fi.isFile()) {
        event->ignore();
        return;
    }

    event->acceptProposedAction();
    emit fileDropped(fi.absoluteFilePath());
}