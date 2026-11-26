#ifndef DROPAREA_H
#define DROPAREA_H

#include <QFrame>
#include <QString>

class DropArea : public QFrame {
    Q_OBJECT
public:
    explicit DropArea(QWidget *parent = nullptr);

signals:
    // Испускается, когда пользователь бросил файл
    void fileDropped(const QString &filePath);

protected:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dragLeaveEvent(QDragLeaveEvent *event) override;
    void dropEvent(QDropEvent *event) override;

private:
    void setHighlighted(bool on);
};

#endif // DROPAREA_H
