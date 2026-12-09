// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/overviewpage.h>
#include <qt/forms/ui_overviewpage.h>

#include <chainparams.h>
#include <key_io.h>
#include <wallet/ct_sunset.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/guiconstants.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/transactionfilterproxy.h>
#include <qt/transactionoverviewwidget.h>
#include <qt/transactiontablemodel.h>
#include <qt/walletmodel.h>

#include <qt/askpassphrasedialog.h>

#include <QAbstractItemDelegate>
#include <QApplication>
#include <QInputDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QDateTime>
#include <QPainter>
#include <QPixmap>

#include <limits>
#include <QStatusTipEvent>

#include <algorithm>
#include <map>

#define DECORATION_SIZE 54
#define NUM_ITEMS 5

Q_DECLARE_METATYPE(interfaces::WalletBalances)

class TxViewDelegate : public QAbstractItemDelegate
{
    Q_OBJECT
public:
    explicit TxViewDelegate(const PlatformStyle* _platformStyle, QObject* parent = nullptr)
        : QAbstractItemDelegate(parent), platformStyle(_platformStyle)
    {
        connect(this, &TxViewDelegate::width_changed, this, &TxViewDelegate::sizeHintChanged);
    }

    inline void paint(QPainter *painter, const QStyleOptionViewItem &option,
                      const QModelIndex &index ) const override
    {
        painter->save();

        QIcon icon = qvariant_cast<QIcon>(index.data(TransactionTableModel::RawDecorationRole));
        QRect mainRect = option.rect;
        QRect decorationRect(mainRect.topLeft(), QSize(DECORATION_SIZE, DECORATION_SIZE));
        int xspace = DECORATION_SIZE + 8;
        int ypad = 6;
        int halfheight = (mainRect.height() - 2*ypad)/2;
        QRect amountRect(mainRect.left() + xspace, mainRect.top()+ypad, mainRect.width() - xspace, halfheight);
        QRect addressRect(mainRect.left() + xspace, mainRect.top()+ypad+halfheight, mainRect.width() - xspace, halfheight);
        icon = platformStyle->SingleColorIcon(icon);
        icon.paint(painter, decorationRect);

        QDateTime date = index.data(TransactionTableModel::DateRole).toDateTime();
        QString address = index.data(Qt::DisplayRole).toString();
        qint64 amount = index.data(TransactionTableModel::AmountRole).toLongLong();
        bool confirmed = index.data(TransactionTableModel::ConfirmedRole).toBool();
        // RCPU CT: an unblindable amount is unknown, not zero. Show the same
        // "—" placeholder the transaction list uses instead of "0.00000000".
        const bool amount_known = index.data(TransactionTableModel::AmountKnownRole).toBool();
        QVariant value = index.data(Qt::ForegroundRole);
        QColor foreground = option.palette.color(QPalette::Text);
        if(value.canConvert<QBrush>())
        {
            QBrush brush = qvariant_cast<QBrush>(value);
            foreground = brush.color();
        }

        if (index.data(TransactionTableModel::WatchonlyRole).toBool()) {
            QIcon iconWatchonly = qvariant_cast<QIcon>(index.data(TransactionTableModel::WatchonlyDecorationRole));
            QRect watchonlyRect(addressRect.left(), addressRect.top(), 16, addressRect.height());
            iconWatchonly = platformStyle->TextColorIcon(iconWatchonly);
            iconWatchonly.paint(painter, watchonlyRect);
            addressRect.setLeft(addressRect.left() + watchonlyRect.width() + 5);
        }

        painter->setPen(foreground);
        QRect boundingRect;
        painter->drawText(addressRect, Qt::AlignLeft | Qt::AlignVCenter, address, &boundingRect);

        if(!amount_known)
        {
            foreground = option.palette.color(QPalette::Text);
        }
        else if(amount < 0)
        {
            foreground = COLOR_NEGATIVE;
        }
        else if(!confirmed)
        {
            foreground = COLOR_UNCONFIRMED;
        }
        else
        {
            foreground = option.palette.color(QPalette::Text);
        }
        painter->setPen(foreground);
        QString amountText = amount_known
            ? BitcoinUnits::formatWithUnit(unit, amount, true, BitcoinUnits::SeparatorStyle::ALWAYS)
            : QStringLiteral("—");
        if(amount_known && !confirmed)
        {
            amountText = QString("[") + amountText + QString("]");
        }

        QRect amount_bounding_rect;
        painter->drawText(amountRect, Qt::AlignRight | Qt::AlignVCenter, amountText, &amount_bounding_rect);

        painter->setPen(option.palette.color(QPalette::Text));
        QRect date_bounding_rect;
        painter->drawText(amountRect, Qt::AlignLeft | Qt::AlignVCenter, GUIUtil::dateTimeStr(date), &date_bounding_rect);

        // 0.4*date_bounding_rect.width() is used to visually distinguish a date from an amount.
        const int minimum_width = 1.4 * date_bounding_rect.width() + amount_bounding_rect.width();
        const auto search = m_minimum_width.find(index.row());
        if (search == m_minimum_width.end() || search->second != minimum_width) {
            m_minimum_width[index.row()] = minimum_width;
            Q_EMIT width_changed(index);
        }

        painter->restore();
    }

    inline QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        const auto search = m_minimum_width.find(index.row());
        const int minimum_text_width = search == m_minimum_width.end() ? 0 : search->second;
        return {DECORATION_SIZE + 8 + minimum_text_width, DECORATION_SIZE};
    }

    BitcoinUnit unit{BitcoinUnit::BTC};

Q_SIGNALS:
    //! An intermediate signal for emitting from the `paint() const` member function.
    void width_changed(const QModelIndex& index) const;

private:
    const PlatformStyle* platformStyle;
    mutable std::map<int, int> m_minimum_width;
};

#include <qt/overviewpage.moc>

OverviewPage::OverviewPage(const PlatformStyle *platformStyle, QWidget *parent) :
    QWidget(parent),
    ui(new Ui::OverviewPage),
    m_platform_style{platformStyle},
    txdelegate(new TxViewDelegate(platformStyle, this))
{
    ui->setupUi(this);

    // use a SingleColorIcon for the "out of sync warning" icon
    QIcon icon = m_platform_style->SingleColorIcon(QStringLiteral(":/icons/warning"));
    ui->labelTransactionsStatus->setIcon(icon);
    ui->labelWalletStatus->setIcon(icon);

    // Recent transactions
    ui->listTransactions->setItemDelegate(txdelegate);
    ui->listTransactions->setIconSize(QSize(DECORATION_SIZE, DECORATION_SIZE));
    ui->listTransactions->setMinimumHeight(NUM_ITEMS * (DECORATION_SIZE + 2));
    ui->listTransactions->setAttribute(Qt::WA_MacShowFocusRect, false);

    connect(ui->listTransactions, &TransactionOverviewWidget::clicked, this, &OverviewPage::handleTransactionClicked);

    // start with displaying the "out of sync" warnings
    showOutOfSyncWarning(true);
    connect(ui->labelWalletStatus, &QPushButton::clicked, this, &OverviewPage::outOfSyncWarningClicked);
    connect(ui->labelTransactionsStatus, &QPushButton::clicked, this, &OverviewPage::outOfSyncWarningClicked);

    // Decorative banner shown below the balances box
    ui->labelBanner->installEventFilter(this);
    updateBanner();

    // RCPU: make the CT sunset migration discoverable instead of requiring a
    // PowerShell script. The button is only shown while a CT balance exists and
    // the sunset has not passed.
    m_migrateCTButton = new QPushButton(tr("Migrate confidential balance..."), this);
    m_migrateCTButton->setToolTip(tr("Move all confirmed confidential outputs to a transparent rcpu1... address. This cannot use RBF."));
    m_migrateCTButton->setVisible(false);
    ui->verticalLayout->addWidget(m_migrateCTButton);
    connect(m_migrateCTButton, &QPushButton::clicked, this, &OverviewPage::migrateCT);
}

void OverviewPage::updateBanner()
{
    static const QPixmap source(QStringLiteral(":/images/rcpu_banner"));
    if (source.isNull()) return;

    // Keep the banner close to its native resolution so it never turns blurry.
    const QSize available = ui->labelBanner->size().boundedTo(QSize(280, 280));
    if (available.isEmpty()) return;

    const qreal dpr = devicePixelRatioF();
    QPixmap scaled = source.scaled(available * dpr, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    scaled.setDevicePixelRatio(dpr);
    ui->labelBanner->setPixmap(scaled);
}

bool OverviewPage::eventFilter(QObject* object, QEvent* event)
{
    if (object == ui->labelBanner && event->type() == QEvent::Resize) {
        updateBanner();
    }
    return QWidget::eventFilter(object, event);
}

void OverviewPage::handleTransactionClicked(const QModelIndex &index)
{
    if(filter)
        Q_EMIT transactionClicked(filter->mapToSource(index));
}

void OverviewPage::setPrivacy(bool privacy)
{
    m_privacy = privacy;
    clientModel->getOptionsModel()->setOption(OptionsModel::OptionID::MaskValues, privacy);
    const auto& balances = walletModel->getCachedBalance();
    if (balances.balance != -1) {
        setBalance(balances);
    }

    ui->listTransactions->setVisible(!m_privacy);

    const QString status_tip = m_privacy ? tr("Privacy mode activated for the Overview tab. To unmask the values, uncheck Settings->Mask values.") : "";
    setStatusTip(status_tip);
    QStatusTipEvent event(status_tip);
    QApplication::sendEvent(this, &event);
}

OverviewPage::~OverviewPage()
{
    delete ui;
}

void OverviewPage::setBalance(const interfaces::WalletBalances& balances)
{
    BitcoinUnit unit = walletModel->getOptionsModel()->getDisplayUnit();
    if (walletModel->wallet().isLegacy()) {
        if (walletModel->wallet().privateKeysDisabled()) {
            ui->labelBalance->setText(BitcoinUnits::formatWithPrivacy(unit, balances.watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelUnconfirmed->setText(BitcoinUnits::formatWithPrivacy(unit, balances.unconfirmed_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelImmature->setText(BitcoinUnits::formatWithPrivacy(unit, balances.immature_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelTotal->setText(BitcoinUnits::formatWithPrivacy(unit, balances.watch_only_balance + balances.unconfirmed_watch_only_balance + balances.immature_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
        } else {
            ui->labelBalance->setText(BitcoinUnits::formatWithPrivacy(unit, balances.balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelUnconfirmed->setText(BitcoinUnits::formatWithPrivacy(unit, balances.unconfirmed_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelImmature->setText(BitcoinUnits::formatWithPrivacy(unit, balances.immature_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelTotal->setText(BitcoinUnits::formatWithPrivacy(unit, balances.balance + balances.unconfirmed_balance + balances.immature_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelWatchAvailable->setText(BitcoinUnits::formatWithPrivacy(unit, balances.watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelWatchPending->setText(BitcoinUnits::formatWithPrivacy(unit, balances.unconfirmed_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelWatchImmature->setText(BitcoinUnits::formatWithPrivacy(unit, balances.immature_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
            ui->labelWatchTotal->setText(BitcoinUnits::formatWithPrivacy(unit, balances.watch_only_balance + balances.unconfirmed_watch_only_balance + balances.immature_watch_only_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
        }
    } else {
        ui->labelBalance->setText(BitcoinUnits::formatWithPrivacy(unit, balances.balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
        ui->labelUnconfirmed->setText(BitcoinUnits::formatWithPrivacy(unit, balances.unconfirmed_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
        ui->labelImmature->setText(BitcoinUnits::formatWithPrivacy(unit, balances.immature_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
        ui->labelTotal->setText(BitcoinUnits::formatWithPrivacy(unit, balances.balance + balances.unconfirmed_balance + balances.immature_balance, BitcoinUnits::SeparatorStyle::ALWAYS, m_privacy));
    }
    // only show immature (newly mined) balance if it's non-zero, so as not to complicate things
    // for the non-mining users
    bool showImmature = balances.immature_balance != 0;
    bool showWatchOnlyImmature = balances.immature_watch_only_balance != 0;

    // for symmetry reasons also show immature label when the watch-only one is shown
    ui->labelImmature->setVisible(showImmature || showWatchOnlyImmature);
    ui->labelImmatureText->setVisible(showImmature || showWatchOnlyImmature);
    ui->labelWatchImmature->setVisible(!walletModel->wallet().privateKeysDisabled() && showWatchOnlyImmature); // show watch-only immature balance
    updateMigrateButton();
}

// show/hide watch-only labels
void OverviewPage::updateWatchOnlyLabels(bool showWatchOnly)
{
    ui->labelSpendable->setVisible(showWatchOnly);      // show spendable label (only when watch-only is active)
    ui->labelWatchonly->setVisible(showWatchOnly);      // show watch-only label
    ui->lineWatchBalance->setVisible(showWatchOnly);    // show watch-only balance separator line
    ui->labelWatchAvailable->setVisible(showWatchOnly); // show watch-only available balance
    ui->labelWatchPending->setVisible(showWatchOnly);   // show watch-only pending balance
    ui->labelWatchTotal->setVisible(showWatchOnly);     // show watch-only total balance

    if (!showWatchOnly)
        ui->labelWatchImmature->hide();
}

void OverviewPage::setClientModel(ClientModel *model)
{
    this->clientModel = model;
    if (model) {
        // Show warning, for example if this is a prerelease version
        connect(model, &ClientModel::alertsChanged, this, &OverviewPage::updateAlerts);
        connect(model, &ClientModel::numBlocksChanged, this,
                [this, model](int, const QDateTime&, double, SyncType, SynchronizationState) {
                    updateAlerts(model->getStatusBarWarnings());
                });
        updateAlerts(model->getStatusBarWarnings());

        connect(model->getOptionsModel(), &OptionsModel::fontForMoneyChanged, this, &OverviewPage::setMonospacedFont);
        setMonospacedFont(clientModel->getOptionsModel()->getFontForMoney());
    }
}

void OverviewPage::setWalletModel(WalletModel *model)
{
    this->walletModel = model;
    updateMigrateButton();
    if(model && model->getOptionsModel())
    {
        // Set up transaction list
        filter.reset(new TransactionFilterProxy());
        filter->setSourceModel(model->getTransactionTableModel());
        filter->setDynamicSortFilter(true);
        filter->setSortRole(Qt::EditRole);
        filter->setShowInactive(false);
        filter->sort(TransactionTableModel::Date, Qt::DescendingOrder);

        ui->listTransactions->setModel(filter.get());
        ui->listTransactions->setModelColumn(TransactionTableModel::ToAddress);

        connect(filter.get(), &TransactionFilterProxy::rowsInserted, this, &OverviewPage::LimitTransactionRows);
        connect(filter.get(), &TransactionFilterProxy::rowsRemoved, this, &OverviewPage::LimitTransactionRows);
        connect(filter.get(), &TransactionFilterProxy::rowsMoved, this, &OverviewPage::LimitTransactionRows);
        LimitTransactionRows();
        // Keep up to date with wallet
        setBalance(model->getCachedBalance());
        connect(model, &WalletModel::balanceChanged, this, &OverviewPage::setBalance);

        connect(model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &OverviewPage::updateDisplayUnit);

        interfaces::Wallet& wallet = model->wallet();
        updateWatchOnlyLabels(wallet.haveWatchOnly() && !wallet.privateKeysDisabled());
        connect(model, &WalletModel::notifyWatchonlyChanged, [this](bool showWatchOnly) {
            updateWatchOnlyLabels(showWatchOnly && !walletModel->wallet().privateKeysDisabled());
        });

        connect(model, &WalletModel::encryptionStatusChanged, this, &OverviewPage::updateUnlockButton);
    }

    updateUnlockButton();

    // update the display unit, to not use the default ("BTC")
    updateDisplayUnit();
}

void OverviewPage::changeEvent(QEvent* e)
{
    if (e->type() == QEvent::PaletteChange) {
        QIcon icon = m_platform_style->SingleColorIcon(QStringLiteral(":/icons/warning"));
        ui->labelTransactionsStatus->setIcon(icon);
        ui->labelWalletStatus->setIcon(icon);
    }

    QWidget::changeEvent(e);
}

// Only show most recent NUM_ITEMS rows
void OverviewPage::LimitTransactionRows()
{
    if (filter && ui->listTransactions && ui->listTransactions->model() && filter.get() == ui->listTransactions->model()) {
        for (int i = 0; i < filter->rowCount(); ++i) {
            ui->listTransactions->setRowHidden(i, i >= NUM_ITEMS);
        }
    }
}

void OverviewPage::updateDisplayUnit()
{
    if (walletModel && walletModel->getOptionsModel()) {
        const auto& balances = walletModel->getCachedBalance();
        if (balances.balance != -1) {
            setBalance(balances);
        }

        // Update txdelegate->unit with the current unit
        txdelegate->unit = walletModel->getOptionsModel()->getDisplayUnit();

        ui->listTransactions->update();
    }
}

void OverviewPage::updateMigrateButton()
{
    if (!m_migrateCTButton) return;
    if (!walletModel) {
        m_migrateCTButton->setVisible(false);
        return;
    }
    const auto balances = walletModel->getCachedBalance();
    const int height = clientModel ? clientModel->getNumBlocks() : 0;
    const int sunset = Params().GetConsensus().nCTSunsetHeight;
    const bool show = balances.ct_balance > 0 && (height <= 0 || height < sunset);
    m_migrateCTButton->setVisible(show);
    m_migrateCTButton->setText(show
        ? tr("Migrate confidential balance (%1)...").arg(BitcoinUnits::formatWithUnit(BitcoinUnits::Unit::BTC, balances.ct_balance))
        : tr("Migrate confidential balance..."));
    if (show) {
        m_migrateCTButton->setToolTip(tr("Move %1 from confidential outputs to a transparent rcpu1... address. This cannot use RBF.")
            .arg(BitcoinUnits::formatWithUnit(BitcoinUnits::Unit::BTC, balances.ct_balance)));
    }
}

void OverviewPage::updateAlerts(const QString &warnings)
{
    QString text = warnings;
    if (clientModel) {
        const int height = clientModel->getNumBlocks();
        const int sunset = Params().GetConsensus().nCTSunsetHeight;
        if (height > 0 && sunset != std::numeric_limits<int>::max()) {
            if (!text.isEmpty()) text += "\n";
            if (height >= sunset) {
                text += tr("CT sunset is active at block %1. Confidential funds are frozen; migration is no longer possible.").arg(sunset);
            } else {
                const int stop_height = wallet::CTStopHeight(sunset);
                text += tr("CT sunset at block %1: %2 blocks left. Stop sending confidential transactions at block %3 (%4 blocks before sunset).")
                            .arg(sunset).arg(sunset - height).arg(stop_height).arg(sunset - stop_height);
            }
        }
    }
    this->ui->labelAlerts->setVisible(!text.isEmpty());
    this->ui->labelAlerts->setText(text);
    updateMigrateButton();

    // One-time modal warning per wallet when the wallet still holds a known
    // confidential balance near the sunset. The label above is always visible;
    // this makes the migration requirement impossible to miss once per wallet
    // per GUI session, including when switching between wallets.
    if (clientModel && walletModel) {
        const QString wallet_name = walletModel->getWalletName();
        if (!m_ct_sunset_popup_shown_wallets.contains(wallet_name)) {
            const auto balances = walletModel->getCachedBalance();
            const int height = clientModel->getNumBlocks();
            const int sunset = Params().GetConsensus().nCTSunsetHeight;
            const int stop_height = wallet::CTStopHeight(sunset);
            if (balances.balance != -1 && sunset != std::numeric_limits<int>::max() &&
                height + wallet::CT_SUNSET_WARN_MARGIN >= sunset && balances.ct_balance > 0) {
                m_ct_sunset_popup_shown_wallets.insert(wallet_name);
                QMessageBox::warning(this, tr("CT sunset migration required"),
                    tr("This wallet still holds %1 in confidential outputs.\n\n"
                       "CT sending and receiving stop at block %2; block %3 is the hard sunset. "
                       "Migrate to a transparent rcpu1... address now. This transaction cannot use RBF, "
                       "so do not wait for the final blocks.")
                        .arg(BitcoinUnits::formatWithUnit(BitcoinUnits::Unit::BTC, balances.ct_balance))
                        .arg(stop_height).arg(sunset));
            }
        }
    }
}

void OverviewPage::showOutOfSyncWarning(bool fShow)
{
    ui->labelWalletStatus->setVisible(fShow);
    ui->labelTransactionsStatus->setVisible(fShow);
}

void OverviewPage::setMonospacedFont(const QFont& f)
{
    ui->labelBalance->setFont(f);
    ui->labelUnconfirmed->setFont(f);
    ui->labelImmature->setFont(f);
    ui->labelTotal->setFont(f);
    ui->labelWatchAvailable->setFont(f);
    ui->labelWatchPending->setFont(f);
    ui->labelWatchImmature->setFont(f);
    ui->labelWatchTotal->setFont(f);
}

void OverviewPage::migrateCT()
{
    if (!walletModel) return;
    bool ok{false};
    const QString address = QInputDialog::getText(this, tr("Migrate confidential balance"),
        tr("Transparent rcpu1... destination address:"), QLineEdit::Normal, QString{}, &ok).trimmed();
    if (!ok || address.isEmpty()) return;
    if (!walletModel->validateAddress(address) || IsConfidentialAddress(address.toStdString(), Params())) {
        QMessageBox::warning(this, tr("Invalid address"), tr("Enter a valid transparent rcpu1... address."));
        return;
    }
    const auto balances = walletModel->getCachedBalance();
    if (balances.ct_balance <= 0) {
        QMessageBox::information(this, tr("Nothing to migrate"), tr("This wallet has no confidential balance."));
        return;
    }
    if (QMessageBox::warning(this, tr("Migrate confidential balance"),
            tr("Move %1 from confidential outputs to %2?\n\nThis transaction cannot use RBF. Review the address before confirming.")
                .arg(BitcoinUnits::formatWithUnit(BitcoinUnits::Unit::BTC, balances.ct_balance), address),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
        return;
    }
    const int height = clientModel ? clientModel->getNumBlocks() : 0;
    const int sunset = Params().GetConsensus().nCTSunsetHeight;
    const int stop_height = wallet::CTStopHeight(sunset);
    bool force{false};
    if (height >= stop_height && height < sunset) {
        if (QMessageBox::warning(this, tr("CT stop height passed"),
                tr("The normal CT stop height (%1) has passed. Only %2 blocks remain before the consensus sunset (%3).\n\n"
                   "Force the migration anyway? This is an emergency override and cannot use RBF.")
                    .arg(stop_height).arg(sunset - height).arg(sunset),
                QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
            return;
        }
        force = true;
    }
    const auto result = walletModel->sweepCT(address, /*broadcast=*/true, force);
    if (!result.ok) {
        QMessageBox::critical(this, tr("CT migration failed"), result.error);
        return;
    }
    QMessageBox::information(this, tr("CT migration broadcast"),
        tr("Transaction %1 was broadcast. Wait for confirmation before the sunset height.").arg(result.txid));
}

void OverviewPage::on_unlockButton_clicked()
{
    if (!walletModel) return;

    AskPassphraseDialog dlg(AskPassphraseDialog::Unlock, this);
    dlg.setModel(walletModel);
    dlg.exec();
    // AskPassphraseDialog already triggers triggerUnblindRescan() on success.
}

void OverviewPage::updateUnlockButton()
{
    if (!walletModel) {
        ui->unlockButton->setVisible(false);
        return;
    }

    const WalletModel::EncryptionStatus status = walletModel->getEncryptionStatus();
    if (status == WalletModel::Unencrypted || status == WalletModel::NoKeys) {
        ui->unlockButton->setVisible(false);
        return;
    }

    ui->unlockButton->setVisible(true);
    const bool locked = (status == WalletModel::Locked);
    ui->unlockButton->setEnabled(locked);
    if (locked) {
        // RCPU CT: a locked wallet purges its plaintext amounts, so the
        // balances above exclude them. Say so instead of showing a bare 0.
        ui->unlockButton->setText(tr("Unlock to see confidential amounts"));
        ui->unlockButton->setToolTip(tr("Confidential amounts are hidden while the wallet is locked and are not included in the balances above."));
    } else {
        ui->unlockButton->setText(tr("Unlocked"));
        ui->unlockButton->setToolTip(QString());
    }
}
