#pragma once

#include "JsonUtil.h"
#include "WorkbenchControls.h"

#include <functional>
#include <utility>

class DataGridView;
class EngineClient;
class ResultWidget;

class SnapshotAuditDialog final : public nuski::ui::ModalDialog {
public:
    using PivotCallback = std::function<void(const std::string&, const std::string&)>;
    using FilePicker = std::function<std::string()>;

    static SnapshotAuditDialog& open(nuski::ui::OverlayStack&, nuski::ui::UiContext&,
                                     EngineClient*, std::string token, PivotCallback onPivot = {});
    static SnapshotAuditDialog& openChanges(nuski::ui::OverlayStack&, nuski::ui::UiContext&,
                                            EngineClient&, std::string token);
    nuski::Signal<const std::string&, const std::string&> pivotRequested;
    void setOpenPickerForTesting(FilePicker picker) { openPicker_ = std::move(picker); }
    void setSavePickerForTesting(FilePicker picker) { savePicker_ = std::move(picker); }
    void onDismiss(nuski::ui::UiContext&) override;

private:
    enum class Mode { Tools, Changes };
    SnapshotAuditDialog(nuski::ui::OverlayStack&, nuski::ui::UiContext&, EngineClient*,
                        std::string, PivotCallback, Mode);
    void paintChildren(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    void buildSnapshots();
    void buildDiff();
    void buildChanges();
    void addDiffTable(nuski::ui::Widget&);
    void addSaveControls(nuski::ui::Widget&);
    void buildCheck();
    nuski::ui::Button& action(nuski::ui::Widget&, std::string id, std::string caption,
                              void (SnapshotAuditDialog::*)());
    void pivot(std::string target, std::string operation);
    void refresh();
    void saveSnapshot();
    void showSnapshot();
    void removeSnapshot();
    void exportSnapshot();
    void importSnapshot();
    void runDiff();
    void compareActive();
    void copyChanges();
    void clearDiff();
    void expire(const std::string& token, const std::string& reason);
    void loadPolicy();
    void runCheck();
    std::string pickFile(std::string title, nuski::window::FileFilter filter, std::string defaultName = {});

    void cancelPending();
    void begin(const std::function<std::string(EngineClient&)>& send, bool cancelable = false);
    bool finishRequest(const std::string& id, const std::string& status);
    void complete(const std::string& id, const std::string& method, const JsonUtil::Value&);
    void populateList(const JsonUtil::Array&);
    void snapshotChanged();
    void populateReports(const JsonUtil::Array&);
    void showReport();
    void populateBaselines(const JsonUtil::Object&);
    void displayDiff(const JsonUtil::Object&, const JsonUtil::Object* display);
    void displayCheck(const JsonUtil::Object&);

    nuski::ui::OverlayStack& stack_;
    nuski::ui::UiContext& ctx_;
    nuski::WeakRef<EngineClient> engine_;
    nuski::ScopedConnection close_;
    std::string token_, requestId_, exportPath_;
    bool cancelable_ = false;
    const Mode mode_;
    bool settingBaselines_ = false;
    std::string brief_;
    PivotCallback onPivot_;
    FilePicker openPicker_, savePicker_;

    ClosableTabBar& tabs_;
    nuski::ui::StackBox& pages_;
    nuski::ui::Label& status_;
    nuski::ui::LineEdit* label_;
    nuski::ui::Button *save_, *copy_;
    nuski::ui::Label* scope_ = nullptr;
    DynamicComboBox *snapshot_ = nullptr, *report_ = nullptr;
    nuski::ui::Button *show_ = nullptr, *export_ = nullptr, *remove_ = nullptr;
    JsonUtil::Array reports_;
    ResultWidget* result_ = nullptr;
    DynamicComboBox *before_, *after_ = nullptr;
    nuski::ui::CheckBox *live_ = nullptr, *allow_ = nullptr;
    DataGridView* diff_;
    DynamicComboBox *source_ = nullptr, *against_ = nullptr, *scrutiny_ = nullptr;
    nuski::ui::TextEdit* policy_ = nullptr;
    DataGridView* checks_ = nullptr;
};
