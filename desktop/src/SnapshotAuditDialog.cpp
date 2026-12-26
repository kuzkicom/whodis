#include "SnapshotAuditDialog.h"

#include "EngineClient.h"
#include "ResultWidget.h"

#include <fstream>

#include <nuski/core/fs.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
constexpr auto title = "Snapshots, Diff and Policy Check";
constexpr std::size_t policyLimit = 2 << 20;
constexpr auto policyError = "Cannot read policy. The file must be at most 2 MiB.";

const Object& object(const Value& value)
{
    static const Object empty;
    const auto* result = asObject(value);
    return result ? *result : empty;
}

const Array& array(const Object& parent, std::string_view key)
{
    static const Array empty;
    const auto* result = getArray(parent, key);
    return result ? *result : empty;
}

std::string details(const Object& parent, std::string_view key)
{
    const auto* field = JsonUtil::find(parent, key);
    return field ? ReportView::details(*field) : "";
}

std::string changeValues(const Object& change, std::string_view key)
{
    // Diff encodes each item of an array as canonical JSON. Show records on
    // separate lines and decode their fields, keeping plain scalars intact.
    std::vector<std::string> values;
    for (const auto& value : getStringList(change, key)) {
        if (value.starts_with('{')) {
            if (const auto record = parseObject(value)) {
                if (record->size() == 3 && getString(*record, "type") && getString(*record, "name") && getString(*record, "value")) {
                    values.push_back(getStringOr(*record, "type") + "  " + getStringOr(*record, "name")
                                     + "  " + getStringOr(*record, "value"));
                } else {
                    values.push_back(ReportView::details(*record));
                }
                continue;
            }
        }
        values.push_back(value);
    }
    return joinStrings(values, "\n");
}

std::string canonical(const Object& report)
{
    const auto* subject = getObject(report, "subject");
    return subject ? getStringOr(*subject, "canonical") : "";
}

std::vector<DataGridView::Row> groupedRows(std::vector<DataGridView::Row>& rows, const Array& groups)
{
    std::vector<DataGridView::Row> result;
    for (const auto& entry : groups) {
        const auto& section = object(entry);
        DataGridView::Row group;
        group.isGroup = true;
        group.selectable = false;
        group.cells = {{getStringOr(section, "name"), {}, {}, true}, {}, {}, {}};
        for (const auto& item : array(section, "rows")) {
            const auto index = asInt64(item);
            if (index && *index >= 0 && std::size_t(*index) < rows.size())
                group.children.emplace_back(std::move(rows[std::size_t(*index)]));
        }
        if (!group.children.empty())
            result.emplace_back(std::move(group));
    }
    return result;
}

std::filesystem::path nativePath(const std::string& path)
{
    return std::filesystem::path(std::u8string(path.begin(), path.end()));
}

FlexBox& row(Widget& page)
{
    auto& line = page.emplace<FlexBox>(Direction::Row, 8);
    line.flexShrink = 0;
    return line;
}

DynamicComboBox* selector(Widget& parent, std::string id, std::string name)
{
    auto& combo = parent.emplace<DynamicComboBox>();
    combo.semanticId = id;
    combo.accessibleName = std::move(name);
    combo.allowElide = true;
    return &combo;
}

DynamicComboBox* field(Widget& page, std::string id, std::string name)
{
    auto& line = row(page);
    line.emplace<Label>(name).preferred.width = 80;
    auto* combo = selector(line, std::move(id), std::move(name));
    combo->flexGrow = 1;
    return combo;
}

DataGridView* table(Widget& page, std::string id, std::string name,
                    std::vector<DataGridView::ColumnConfig> columns)
{
    std::vector<int> weights;
    for (const auto& column : columns)
        weights.push_back(column.weight);
    auto& view = page.emplace<DataGridView>(std::move(columns));
    view.semanticId = id;
    view.accessibleName = std::move(name);
    view.configurePersistence("audit/" + id, std::move(weights));
    view.flexGrow = 1;
    return &view;
}

class RemovePrompt final : public ConfirmDialog {
public:
    RemovePrompt(OverlayStack& stack, UiContext& ctx, const std::string& reference)
        : ConfirmDialog("Remove snapshot", "Permanently remove snapshot " + reference + "?", "Remove")
    {
        semanticId = "removeSnapshotPrompt";
        close_ = finished.connect([this, &stack, &ctx](bool) {
            if (stack.top() == this)
                stack.close(ctx);
        });
    }

    void onDismiss(UiContext& ctx) override
    {
        close_.disconnect();
        ConfirmDialog::onDismiss(ctx);
    }

    bool onKey(const KeyEvent& event, UiContext& ctx) override
    {
        if (event.pressed && event.key == Key::Return) {
            reject();
            return true;
        }
        return ConfirmDialog::onKey(event, ctx);
    }

private:
    nuski::ScopedConnection close_;
};
} // namespace

SnapshotAuditDialog& SnapshotAuditDialog::open(OverlayStack& stack, UiContext& ctx,
                                             EngineClient* engine, std::string token, PivotCallback onPivot)
{
    auto dialog = std::unique_ptr<SnapshotAuditDialog>(
        new SnapshotAuditDialog(stack, ctx, engine, std::move(token), std::move(onPivot), Mode::Tools));
    auto& audit = *dialog;
    stack.push(std::move(dialog), ctx);
    audit.refresh();
    return audit;
}

SnapshotAuditDialog& SnapshotAuditDialog::openChanges(OverlayStack& stack, UiContext& ctx,
                                                     EngineClient& engine, std::string token)
{
    auto dialog = std::unique_ptr<SnapshotAuditDialog>(
        new SnapshotAuditDialog(stack, ctx, &engine, std::move(token), {}, Mode::Changes));
    auto& changes = *dialog;
    stack.push(std::move(dialog), ctx);
    changes.refresh();
    return changes;
}

SnapshotAuditDialog::SnapshotAuditDialog(OverlayStack& stack, UiContext& ctx, EngineClient* engine,
                                         std::string token, PivotCallback onPivot, Mode mode)
    : ModalDialog(mode == Mode::Changes ? "Changes since snapshot" : title)
    , stack_(stack), ctx_(ctx), token_(std::move(token)), mode_(mode), onPivot_(std::move(onPivot))
    , tabs_(body.emplace<ClosableTabBar>()), pages_(body.emplace<StackBox>()), status_(body.emplace<Label>())
{
    semanticId = "snapshotAuditDialog";
    accessibleName = heading.accessibleName;
    preferred = {980, 690};
    body.flexGrow = pages_.flexGrow = 1;
    tabs_.semanticId = "auditTabs";
    tabs_.accessibleName = "Snapshot tools";
    pages_.semanticId = "auditPages";
    status_.semanticId = "auditStatus";
    status_.wordWrap = true;
    status_.flexShrink = 0;
    if (mode_ == Mode::Changes) {
        tabs_.visible = false;
        buildChanges();
    } else {
        for (const auto* name : {"Snapshots", "Diff", "Policy Check"})
            tabs_.addTab(name, {}, false);
        buildSnapshots();
        buildDiff();
        buildCheck();
    }

    auto& close = buttonBar.emplace<Button>("Close", ButtonVariant::Primary);
    close.semanticId = "auditClose";
    const auto weak = nuski::WeakRef(*this);
    keep(tabs_.changed.connect(weak, [](SnapshotAuditDialog& self, std::size_t index) {
        self.pages_.active = index;
    }));
    keep(close.clicked.connect(weak, &SnapshotAuditDialog::reject));
    close_ = finished.connect([this](bool) {
        cancelPending();
        if (stack_.top() == this)
            stack_.close(ctx_);
    });
    if (engine) {
        engine_ = nuski::WeakRef(*engine);
        keep(engine->responseReceived.connect(weak, &SnapshotAuditDialog::complete));
        keep(engine->resultUnavailable.connect(weak, &SnapshotAuditDialog::expire));
        keep(engine->engineUnavailable.connect(weak, [](SnapshotAuditDialog& self, const std::string& reason) {
            self.expire(self.token_, reason);
        }));
        keep(engine->requestFailed.connect(weak, [](SnapshotAuditDialog& self, const std::string& id,
                                                    const std::string& method, const std::string& message) {
            if (self.finishRequest(id, message) && method == "snapshot.compatible" && self.scope_)
                self.scope_->accessibleName = "This result cannot be compared.";
        }));
    }
}

void SnapshotAuditDialog::onDismiss(UiContext& ctx)
{
    close_.disconnect();
    cancelPending();
    ModalDialog::onDismiss(ctx);
}

void SnapshotAuditDialog::cancelPending()
{
    if (cancelable_ && !requestId_.empty())
        engine_.invoke([&](EngineClient& engine) { engine.cancel(requestId_); });
    requestId_.clear();
    cancelable_ = false;
}

void SnapshotAuditDialog::expire(const std::string& token, const std::string& reason)
{
    if (token_.empty() || token_ != token)
        return;
    token_.clear();
    save_->states.enabled = false;
    if (mode_ == Mode::Changes) {
        cancelPending();
        pages_.states.enabled = true;
        before_->states.enabled = label_->states.enabled = false;
        scope_->accessibleName = "Run the lookup again to compare or save this result.";
    }
    status_.accessibleName = reason;
}

void SnapshotAuditDialog::paintChildren(Painter& painter, UiContext& ctx)
{
    const auto saved = ctx.theme;
    ctx.theme.textMuted = nuski::ensureContrast(saved.textMuted, saved.surfaceSunken, 5.5);
    ctx.theme.textDisabled = nuski::ensureContrast(saved.textDisabled, saved.surfaceSunken, 5.5);
    ModalDialog::paintChildren(painter, ctx);
    ctx.theme = saved;
}

Button& SnapshotAuditDialog::action(Widget& parent, std::string id, std::string caption,
                                    void (SnapshotAuditDialog::*run)())
{
    auto& button = parent.emplace<Button>(std::move(caption));
    button.semanticId = id;
    button.flexShrink = 0;
    keep(button.clicked.connect(nuski::WeakRef(*this), [run](SnapshotAuditDialog& self) {
        if (self.requestId_.empty() && self.stack_.top() == &self)
            (self.*run)();
    }));
    return button;
}

void SnapshotAuditDialog::addSaveControls(Widget& actions)
{
    label_ = &actions.emplace<LineEdit>();
    label_->semanticId = "snapshotLabel";
    label_->accessibleName = label_->placeholder = "Optional snapshot label";
    label_->flexGrow = 1;
    save_ = &action(actions, "saveSnapshot", "Save Active Result", &SnapshotAuditDialog::saveSnapshot);
    save_->states.enabled = !token_.empty();
}

void SnapshotAuditDialog::buildSnapshots()
{
    auto& page = pages_.emplace<FlexBox>(Direction::Column, 8);
    auto& actions = row(page);
    addSaveControls(actions);
    action(actions, "importSnapshot", "Import…", &SnapshotAuditDialog::importSnapshot);
    action(actions, "refreshSnapshots", "Refresh", &SnapshotAuditDialog::refresh);

    auto& selection = row(page);
    snapshot_ = selector(selection, "snapshotSelector", "Saved snapshot");
    snapshot_->flexGrow = 1;
    show_ = &action(selection, "showSnapshot", "Show", &SnapshotAuditDialog::showSnapshot);
    export_ = &action(selection, "exportSnapshot", "Export…", &SnapshotAuditDialog::exportSnapshot);
    remove_ = &action(selection, "removeSnapshot", "Remove…", &SnapshotAuditDialog::removeSnapshot);
    report_ = selector(page, "snapshotReport", "Snapshot report");
    report_->flexShrink = 0;
    result_ = &page.emplace<ResultWidget>();
    result_->semanticId = "snapshotResult";
    result_->flexGrow = 1;
    snapshotChanged();

    const auto weak = nuski::WeakRef(*this);
    keep(label_->escapePressed.connect(weak, &SnapshotAuditDialog::reject));
    keep(snapshot_->changed.connect(weak, [](SnapshotAuditDialog& self, std::size_t) { self.snapshotChanged(); }));
    keep(report_->changed.connect(weak, [](SnapshotAuditDialog& self, std::size_t) { self.showReport(); }));
    keep(result_->pivotRequested.connect(weak, &SnapshotAuditDialog::pivot));
    keep(result_->investigateRequested.connect(weak, [](SnapshotAuditDialog& self, const std::string& target) {
        self.pivot(target, "investigate");
    }));
}

void SnapshotAuditDialog::pivot(std::string target, std::string operation)
{
    auto callback = onPivot_;
    const auto weak = nuski::WeakRef(*this);
    pivotRequested.emit(target, operation);
    weak.invoke([](SnapshotAuditDialog& self) { self.accept(); });
    if (callback)
        callback(target, operation);
}

void SnapshotAuditDialog::buildDiff()
{
    auto& page = pages_.emplace<FlexBox>(Direction::Column, 8);
    before_ = field(page, "diffBefore", "Before");
    after_ = field(page, "diffAfter", "After");
    live_ = &page.emplace<CheckBox>("Compare with a live replay of the first snapshot");
    live_->semanticId = "diffLive";
    allow_ = &page.emplace<CheckBox>("Allow custom endpoints from this snapshot");
    allow_->semanticId = "allowCustomEndpoints";
    allow_->states.enabled = false;
    const auto weak = nuski::WeakRef(*this);
    keep(live_->toggled.connect(weak, [](SnapshotAuditDialog& self, bool live) {
        self.clearDiff();
        self.after_->states.enabled = !live;
        self.allow_->states.enabled = live;
        self.allow_->setChecked(false);
    }));
    keep(before_->changed.connect(weak, [](SnapshotAuditDialog& self, std::size_t) {
        self.clearDiff();
        self.allow_->setChecked(false);
    }));
    keep(after_->changed.connect(weak, [](SnapshotAuditDialog& self, std::size_t) { self.clearDiff(); }));
    action(page, "runDiff", "Run Diff", &SnapshotAuditDialog::runDiff);
    addDiffTable(page);
}

void SnapshotAuditDialog::buildChanges()
{
    auto& page = pages_.emplace<FlexBox>(Direction::Column, 8);
    scope_ = &page.emplace<Label>("Finding compatible snapshots…");
    scope_->semanticId = "changeScope";
    scope_->wordWrap = true;
    scope_->flexShrink = 0;
    before_ = field(page, "diffBefore", "Baseline");
    before_->states.enabled = false;
    keep(before_->changed.connect(nuski::WeakRef(*this), [](SnapshotAuditDialog& self, std::size_t) {
        if (!self.settingBaselines_)
            self.compareActive();
    }));
    addDiffTable(page);
    addSaveControls(row(page));
    save_->states.enabled = false;
    save_->tooltip = "Save the displayed lookup as a new local snapshot.";
}

void SnapshotAuditDialog::addDiffTable(Widget& page)
{
    diff_ = table(page, "diffTable", "Snapshot changes", {
        {mode_ == Mode::Changes ? "Field" : "Path", 4}, {"Change", 2}, {"Before", 5}, {"After", 5}});
    copy_ = &action(row(page), "copyChanges", "Copy change summary", &SnapshotAuditDialog::copyChanges);
    copy_->tooltip = "Copy only change counts by section. Names, values and warning details are omitted.";
    copy_->states.enabled = false;
}

void SnapshotAuditDialog::buildCheck()
{
    auto& page = pages_.emplace<FlexBox>(Direction::Column, 8);
    source_ = field(page, "checkSource", "Check");
    against_ = field(page, "checkAgainst", "Baseline");
    scrutiny_ = field(page, "scrutiny", "Scrutiny");
    scrutiny_->setOptions({"basic", "standard", "strict"}, {}, 1);
    policy_ = &page.emplace<TextEdit>();
    policy_->semanticId = "policyYaml";
    policy_->monospace = true;
    policy_->wordWrap = true;
    policy_->accessibleName = policy_->placeholder = "Optional policy YAML";
    policy_->flexGrow = 1;
    keep(policy_->escapePressed.connect(nuski::WeakRef(*this), &SnapshotAuditDialog::reject));
    auto& buttons = row(page);
    action(buttons, "loadPolicy", "Load YAML…", &SnapshotAuditDialog::loadPolicy).flexGrow = 1;
    action(buttons, "runCheck", "Run Check", &SnapshotAuditDialog::runCheck).flexGrow = 1;
    checks_ = table(page, "policyTable", "Policy results", {
        {"Rule", 3}, {"Subject", 3}, {"Status", 2}, {"Severity", 2}, {"Message", 5}, {"Evidence", 4}});
    checks_->flexGrow = 3;
}

void SnapshotAuditDialog::begin(const std::function<std::string(EngineClient&)>& send, bool cancelable)
{
    if (!requestId_.empty())
        return;
    if (!engine_.invoke([&](EngineClient& engine) { requestId_ = send(engine); })) {
        status_.accessibleName = "Engine unavailable.";
        return;
    }
    cancelable_ = cancelable;
    tabs_.states.enabled = pages_.states.enabled = false;
    status_.accessibleName = "Working…";
}

bool SnapshotAuditDialog::finishRequest(const std::string& id, const std::string& status)
{
    if (id.empty() || id != requestId_)
        return false;
    requestId_.clear();
    cancelable_ = false;
    tabs_.states.enabled = pages_.states.enabled = true;
    status_.accessibleName = status;
    if (ctx_.window)
        ctx_.window->requestFrame();
    return true;
}

void SnapshotAuditDialog::refresh()
{
    if (mode_ == Mode::Changes) {
        begin([&](EngineClient& engine) { return engine.request("snapshot.compatible", {{"token", token_}}); }, true);
        return;
    }
    begin(&EngineClient::requestSnapshotList);
}

void SnapshotAuditDialog::saveSnapshot()
{
    if (!token_.empty())
        begin([&](EngineClient& engine) { return engine.requestSnapshotSave(token_, trimAscii(label_->text())); });
}

void SnapshotAuditDialog::showSnapshot()
{
    if (!snapshot_->currentData().empty())
        begin([&](EngineClient& engine) { return engine.requestSnapshotShow(snapshot_->currentData()); });
}

void SnapshotAuditDialog::removeSnapshot()
{
    const auto reference = snapshot_->currentData();
    if (reference.empty())
        return;
    auto prompt = std::make_unique<RemovePrompt>(stack_, ctx_, reference);
    prompt->keep(prompt->finished.connect(nuski::WeakRef(*this), [reference](SnapshotAuditDialog& self, bool ok) {
        if (ok)
            self.begin([&](EngineClient& engine) { return engine.requestSnapshotRemove(reference); });
    }));
    auto& buttons = prompt->buttonBar;
    stack_.push(std::move(prompt), ctx_);
    for (const auto& button : buttons.children()) {
        if (button->accessibleName == "Cancel")
            ctx_.focus(button.get());
    }
}

std::string SnapshotAuditDialog::pickFile(std::string caption, nuski::window::FileFilter filter,
                                          std::string defaultName)
{
    const auto weak = nuski::WeakRef(*this);
    const bool save = !defaultName.empty();
    const auto picker = save ? savePicker_ : openPicker_;
    nuski::window::FileDialogOptions options;
    options.title = std::move(caption);
    options.filters.push_back(std::move(filter));
    options.defaultName = std::move(defaultName);
    std::string path;
    if (picker) {
        path = picker();
    } else if (save) {
        path = nuski::window::saveFileDialog(ctx_.window, options).value_or("");
    } else {
        const auto paths = nuski::window::openFileDialog(ctx_.window, options);
        if (!paths.empty())
            path = paths.front();
    }
    if (!weak.alive() || stack_.top() != this || !requestId_.empty())
        return {};
    return path;
}

void SnapshotAuditDialog::exportSnapshot()
{
    const auto reference = snapshot_->currentData();
    if (reference.empty())
        return;
    const auto path = pickFile("Export snapshot", {"JSON", {"json"}}, "snapshot.whodis.json");
    if (path.empty())
        return;
    exportPath_ = path;
    begin([&](EngineClient& engine) { return engine.request("snapshot.export", {{"reference", reference}}); });
}

void SnapshotAuditDialog::importSnapshot()
{
    const auto label = trimAscii(label_->text());
    const auto path = pickFile("Import snapshot", {"JSON", {"json"}});
    if (path.empty())
        return;
    Object params{{"path", path}};
    if (!label.empty())
        params["label"] = label;
    begin([&](EngineClient& engine) { return engine.request("snapshot.import", params); });
}

void SnapshotAuditDialog::runDiff()
{
    const bool live = live_->states.checked;
    if (before_->currentData().empty() || (!live && after_->currentData().empty())) {
        status_.accessibleName = "Select snapshots first.";
        return;
    }
    Object params{{"before", before_->currentData()}, {"live", live},
                  {"allow_custom_endpoints", live && allow_->states.checked}};
    if (!live)
        params["after"] = after_->currentData();
    clearDiff();
    begin([&](EngineClient& engine) { return engine.requestDiff(params); }, live);
}

void SnapshotAuditDialog::clearDiff()
{
    diff_->setRows({});
    brief_.clear();
    copy_->states.enabled = false;
    status_.accessibleName.clear();
}

void SnapshotAuditDialog::copyChanges()
{
    if (!brief_.empty()) {
        ctx_.copy(brief_);
        status_.accessibleName = "Copied a privacy-redacted summary. " + brief_.substr(0, brief_.find('\n'));
    }
}

void SnapshotAuditDialog::compareActive()
{
    const auto id = before_->currentData();
    if (token_.empty() || id.empty() || !requestId_.empty())
        return;
    clearDiff();
    begin([&](EngineClient& engine) { return engine.requestCheck({{"token", token_}, {"against", id}}); });
}

void SnapshotAuditDialog::populateBaselines(const Object& payload)
{
    scope_->accessibleName = getStringOr(payload, "scope");
    std::vector<std::string> names, ids;
    for (const auto& entry : array(payload, "snapshots")) {
        const auto& item = object(entry);
        const auto id = getStringOr(item, "id");
        if (id.empty())
            continue;
        const auto label = getStringOr(item, "label");
        auto date = getStringOr(item, "created_at");
        if (date.size() >= 20 && date[10] == 'T' && date.ends_with('Z'))
            date = date.substr(0, 10) + " " + date.substr(11, 8) + " UTC";
        names.push_back(date + "  ·  " + (label.empty() ? id : label));
        ids.push_back(id);
    }
    settingBaselines_ = true;
    before_->setOptions(std::move(names), std::move(ids));
    settingBaselines_ = false;
    save_->states.enabled = !token_.empty();
    before_->states.enabled = before_->count() > 0;
    if (before_->count() == 0) {
        clearDiff();
        status_.accessibleName = "No compatible snapshot. Save this result to compare it with a future lookup.";
        return;
    }
    compareActive();
}

void SnapshotAuditDialog::loadPolicy()
{
    const auto path = pickFile("Load policy", {"YAML", {"yaml", "yml"}});
    if (path.empty())
        return;
    std::ifstream file(nativePath(path), std::ios::binary);
    std::string bytes(policyLimit + 1, '\0');
    file.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (file.bad() || !file.eof() || file.gcount() > static_cast<std::streamsize>(policyLimit)) {
        status_.accessibleName = policyError;
        return;
    }
    bytes.resize(static_cast<std::size_t>(file.gcount()));
    policy_->setText(std::move(bytes));
    status_.accessibleName.clear();
}

void SnapshotAuditDialog::runCheck()
{
    if (source_->currentIndex() >= source_->count()) {
        status_.accessibleName = "Choose a snapshot or run an investigation first.";
        return;
    }
    const auto& yaml = policy_->text();
    if (yaml.size() > policyLimit) {
        status_.accessibleName = policyError;
        return;
    }
    Object params{{"scrutiny", scrutiny_->currentText()}};
    if (source_->currentData().empty() && token_.empty()) {
        status_.accessibleName = "Run the lookup again or choose a saved snapshot.";
        return;
    }
    if (source_->currentData().empty())
        params["token"] = token_;
    else
        params["snapshot"] = source_->currentData();
    if (!against_->currentData().empty())
        params["against"] = against_->currentData();
    if (!trimAscii(yaml).empty())
        params["policy_yaml"] = yaml;
    checks_->setRows({});
    begin([&](EngineClient& engine) { return engine.requestCheck(params); });
}

void SnapshotAuditDialog::complete(const std::string& id, const std::string& method, const Value& value)
{
    if (!finishRequest(id, {}))
        return;
    const auto& payload = object(value);
    if (method == "snapshot.list") {
        populateList(array(payload, "snapshots"));
    } else if (method == "snapshot.compatible") {
        populateBaselines(payload);
    } else if (method == "snapshot.save" && mode_ == Mode::Changes) {
        // Keep the selected comparison intact. A newly saved baseline would
        // otherwise immediately be compared with the very same observation.
        save_->states.enabled = label_->states.enabled = false;
        status_.accessibleName = "Snapshot saved. Run this lookup again to compare a future result.";
    } else if (method == "snapshot.show") {
        const auto* batch = getObject(payload, "batch");
        if (batch)
            populateReports(array(*batch, "reports"));
        else
            populateReports({});
    } else if (method == "snapshot.export") {
        std::string error;
        const auto content = getString(payload, "content");
        if (!content)
            status_.accessibleName = "Missing snapshot content.";
        else if (nuski::core::AtomicFile::write(nativePath(exportPath_), *content, &error, true))
            status_.accessibleName = "Snapshot exported.";
        else
            status_.accessibleName = error;
    } else if (method == "diff.run") {
        displayDiff(payload, getObject(payload, "display"));
    } else if (method == "check.run" && mode_ == Mode::Changes) {
        if (const auto* changes = getObject(payload, "changes"))
            displayDiff(*changes, getObject(payload, "display"));
        else
            status_.accessibleName = "Comparison unavailable. No change set was returned.";
    } else if (method == "check.run") {
        displayCheck(payload);
    } else {
        refresh();
    }
}

void SnapshotAuditDialog::populateList(const Array& snapshots)
{
    clearDiff();
    std::vector<std::string> names, ids;
    for (const auto& entry : snapshots) {
        const auto& item = object(entry);
        const auto id = getStringOr(item, "id");
        if (id.empty())
            continue;
        names.push_back(trimAscii(joinStrings({getStringOr(item, "label"), details(item, "targets"),
                                              getStringOr(item, "created_at"), id}, "  ")));
        ids.push_back(id);
    }
    snapshot_->setOptions(names, ids);
    snapshotChanged();
    allow_->setChecked(false);
    before_->setOptions(names, ids, ids.size() >= 2 ? 1 : 0);
    after_->setOptions(names, ids);
    status_.accessibleName = std::to_string(ids.size()) + " saved snapshots";

    if (token_.empty())
        source_->setOptions(names, ids);
    names.insert(names.begin(), "No baseline");
    ids.insert(ids.begin(), "");
    against_->setOptions(names, ids);
    if (!token_.empty()) {
        names.front() = "Active result";
        source_->setOptions(std::move(names), std::move(ids));
    }
}

void SnapshotAuditDialog::snapshotChanged()
{
    const bool valid = snapshot_->currentIndex() < snapshot_->count();
    for (auto* button : {show_, export_, remove_})
        button->states.enabled = valid;
    reports_.clear();
    report_->clear();
    report_->visible = false;
    result_->clearResult();
}

void SnapshotAuditDialog::populateReports(const Array& reports)
{
    result_->clearResult();
    reports_ = reports;
    std::vector<std::string> names;
    for (const auto& report : reports_)
        names.push_back(canonical(object(report)));
    report_->visible = names.size() > 1;
    report_->setOptions(std::move(names));
    showReport();
}

void SnapshotAuditDialog::showReport()
{
    const auto index = report_->currentIndex();
    if (index < reports_.size())
        result_->setReportItem({{"input", report_->currentText()}, {"report", reports_[index]}});
}

void SnapshotAuditDialog::displayDiff(const Object& payload, const Object* display)
{
    std::vector<DataGridView::Row> rows;
    // DataGridView chooses text contrast against the cell color, so resolve alpha first.
    const auto before = nuski::blend({210, 60, 55, 60}, ctx_.theme.surface);
    const auto after = nuski::blend({20, 177, 80, 60}, ctx_.theme.surface);
    for (const auto& entry : array(payload, "changes")) {
        const auto& change = object(entry);
        const auto path = getStringOr(change, "path");
        const auto field = mode_ == Mode::Changes ? ReportView::fieldLabel(path.substr(path.rfind('/') + 1)) : path;
        rows.push_back({{{field, path}, {getStringOr(change, "kind")},
                         {changeValues(change, "before"), {}, before},
                         {changeValues(change, "after"), {}, after}}});
    }
    const auto count = rows.size();
    if (display && !array(*display, "groups").empty())
        diff_->setTreeRows(groupedRows(rows, array(*display, "groups")));
    else
        diff_->setRows(std::move(rows));
    const auto warnings = details(payload, "warnings");
    brief_ = display ? getStringOr(*display, "brief") : "";
    copy_->states.enabled = !brief_.empty();
    auto summary = display ? getStringOr(*display, "summary") : "";
    if (summary.empty()) {
        if (!warnings.empty())
            summary = "Comparison incomplete.";
        else
            summary = count ? std::to_string(count) + " changes." : "No material changes.";
    }
    status_.accessibleName = warnings.empty() ? summary : summary + "  " + warnings;
}

void SnapshotAuditDialog::displayCheck(const Object& payload)
{
    std::vector<DataGridView::Row> rows;
    for (const auto& entry : array(payload, "results")) {
        const auto& rule = object(entry);
        rows.push_back({{{getStringOr(rule, "rule_id")}, {canonical(rule)}, {getStringOr(rule, "status")},
                         {getStringOr(rule, "severity")}, {getStringOr(rule, "message")}, {details(rule, "evidence")}}});
    }
    checks_->setRows(std::move(rows));
    auto summary = details(payload, "summary");
    for (auto i = summary.find('\n'); i != std::string::npos; i = summary.find('\n', i + 3))
        summary.replace(i, 1, "   ");
    status_.accessibleName = summary + "   " + details(payload, "errors");
}
