#pragma once

#include "EngineClient.h"
#include "WorkbenchControls.h"

// Preview requests use operation settings only. Target text, recent history
// and the current result are deliberately independent of this panel.
class PrivacyPreview final : public nuski::ui::FlexBox {
public:
    using Options = std::function<JsonUtil::Object(std::string)>;
    PrivacyPreview(EngineClient& engine, Options options, bool chooseOperation);
    void toggle();
    void refresh();
    void hide();

private:
    void display(std::string text);
    nuski::WeakRef<EngineClient> engine_;
    Options options_;
    DynamicComboBox* mode_ = nullptr;
    WrappedTextView* description_;
    std::string pending_;
};
