#pragma once

#include "Appearance.h"

#include <nuski/ui/overlays.h>

class AppearanceDialog final : public nuski::ui::ModalDialog {
public:
    explicit AppearanceDialog(Appearance::Preferences);
    static Appearance::Preferences loadPreferences();
    nuski::Signal<const Appearance::Preferences&> preview;
    bool onKey(const nuski::window::KeyEvent&, nuski::ui::UiContext&) override;

private:
    Appearance::Preferences selection() const;
    void restoreDefaults();
    void save();

    nuski::ui::SegmentedControl& scheme_;
    nuski::ui::ComboBox& interface_;
    nuski::ui::ComboBox& buttons_;
    nuski::ui::ComboBox& density_;
    nuski::ui::Label& hint_;
};
