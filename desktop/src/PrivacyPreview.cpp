#include "PrivacyPreview.h"

#include <nuski/ui/desktop_controls.h>

using namespace nuski::ui;

PrivacyPreview::PrivacyPreview(EngineClient& engine, Options options, bool chooseOperation)
    : FlexBox(Direction::Column, 4, 6), engine_(engine), options_(std::move(options))
{
    visible = false;
    flexShrink = 0;
    semanticId = "privacyPreview";
    const nuski::WeakRef weak(*this);
    auto& bar = emplace<FlexBox>(Direction::Row, 6);
    bar.wrap = true;
    bar.align = Align::Center;
    if (chooseOperation) {
        mode_ = &bar.emplace<DynamicComboBox>();
        mode_->semanticId = "previewOperation";
        mode_->accessibleName = "Preview operation";
        mode_->preferred.width = 178;
        mode_->setOptions({"Registration", "Inspect", "DNS Query", "Compare DNS", "Trace DNS",
                           "Zone Transfer", "Diagnose", "Investigate"},
                          {"registration", "inspect", "dns.query", "dns.compare", "dns.trace",
                           "dns.transfer", "diagnose", "investigate"});
        keep(mode_->changed.connect(weak, [](PrivacyPreview& self, std::size_t) { self.refresh(); }));
    }
    auto& note = bar.emplace<Label>("Preview only. No lookup or file writes.", 13, true);
    note.flexGrow = 1;
    auto& close = bar.emplace<Button>("Close preview", ButtonVariant::Ghost);
    close.semanticId = "closePreview";
    keep(close.clicked.connect(weak, &PrivacyPreview::hide));
    description_ = &emplace<WrappedTextView>();
    description_->semanticId = "previewDescription";
    description_->accessibleName = "Possible network access and local storage";
    description_->preferred.height = 104;

    keep(engine.engineUnavailable.connect(weak, [](PrivacyPreview& self, const std::string&) { self.hide(); }));
    keep(engine.responseReceived.connect(weak, [](PrivacyPreview& self, const std::string& id,
                                                 const std::string& method, const JsonUtil::Value& result) {
        if (id != self.pending_ || method != "preview")
            return;
        const auto* data = JsonUtil::asObject(result);
        self.display(data ? JsonUtil::getStringOr(*data, "summary", "Preview unavailable.") : "Preview unavailable.");
    }));
    keep(engine.requestFailed.connect(weak, [](PrivacyPreview& self, const std::string& id,
                                              const std::string& method, const std::string& message) {
        if (id == self.pending_ && method == "preview")
            self.display("Preview unavailable. " + message);
    }));
}

void PrivacyPreview::display(std::string text)
{
    pending_.clear();
    description_->setText(std::move(text));
    if (auto* ctx = contextPtr(); ctx && ctx->window)
        ctx->window->requestFrame();
}

void PrivacyPreview::hide()
{
    visible = false;
    display({});
}

void PrivacyPreview::toggle()
{
    if (visible)
        return hide();
    visible = true;
    refresh();
}

void PrivacyPreview::refresh()
{
    if (!visible)
        return;
    engine_.invoke([&](EngineClient& engine) {
        if (!engine.supports("preview"))
            return hide();
        auto params = options_(mode_ ? mode_->currentData() : "");
        if (params.empty())
            return display("Select valid options to preview this operation.");
        display("Preparing preview…");
        pending_ = engine.request("preview", params);
    });
}
