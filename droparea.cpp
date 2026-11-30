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

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(10, 10, 10, 10);
    auto *label = new QLabel("Перетащите файл/папку/архив\nсюда или нажмите\n«Выбрать файл»", this);
    label->setAlignment(Qt::AlignCenter);
    label->setStyleSheet("color: #8fa0c8; font-size: 14px; background: transparent;");
    layout->addWidget(label);

    setStyleSheet("DropArea { border: 2px dashed #4a5d8a; border-radius: 8px; background: rgba(32, 50, 92, 120); }");
}

void DropArea::highlight(bool on) {
    if (on) setStyleSheet("DropArea { border: 2px dashed #2a82da; border-radius: 8px; background: rgba(42, 130, 218, 100); }");
    else setStyleSheet("DropArea { border: 2px dashed #4a5d8a; border-radius: 8px; background: rgba(32, 50, 92, 120); }");
}

void DropArea::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasUrls()) {
        const auto urls = event->mimeData()->urls();
        if (!urls.isEmpty() && urls.first().isLocalFile()) {
            event->acceptProposedAction();
            highlight(true);
            return;
        }
    }
    event->ignore();
}

void DropArea::dragLeaveEvent(QDragLeaveEvent *event) { highlight(false); event->accept(); }

void DropArea::dropEvent(QDropEvent *event) {
    highlight(false);
    if (!event->mimeData()->hasUrls()) return;
    const auto urls = event->mimeData()->urls();
    if (urls.isEmpty()) return;
    const QString path = urls.first().toLocalFile();
    QFileInfo fi(path);
    if (!fi.exists()) { event->ignore(); return; }
    event->acceptProposedAction();
    emit fileDropped(fi.absoluteFilePath());
}