#include "AppearanceDialog.h"

#include "SettingsStore.h"

#include <array>

using namespace nuski::ui;
using Appearance::ColorScheme;
using Appearance::Preferences;

namespace {
template<class T>
struct Choice {
    T value;
    const char* key;
    const char* label;
};

// Settings use stable keys, independent of labels, display order and defaults.
constexpr std::array schemes{
    Choice{ColorScheme::System, "system", "System"},
    Choice{ColorScheme::Light, "light", "Light"},
    Choice{ColorScheme::Dark, "dark", "Dark"},
};
constexpr std::array interfaces{
    Choice{InterfaceStyle::Standard, "standard", "Standard"},
    Choice{InterfaceStyle::Sculpted, "sculpted", "Sculpted"},
    Choice{InterfaceStyle::Flat, "flat", "Flat"},
    Choice{InterfaceStyle::Minimal, "minimal", "Minimal"},
    Choice{InterfaceStyle::HighContrast, "high-contrast", "High contrast"},
    Choice{InterfaceStyle::Desktop, "desktop", "Desktop"},
};
constexpr std::array buttons{
    Choice{ButtonStylePreset::Classic, "classic", "Classic"},
    Choice{ButtonStylePreset::ModernFlat, "modern-flat", "Modern flat"},
    Choice{ButtonStylePreset::Soft, "soft", "Soft"},
    Choice{ButtonStylePreset::Pill, "pill", "Pill"},
    Choice{ButtonStylePreset::Square, "square", "Square"},
    Choice{ButtonStylePreset::Outline, "outline", "Outline"},
    Choice{ButtonStylePreset::Compact, "compact", "Compact"},
};
constexpr std::array densities{
    Choice{UiDensity::Standard, "standard", "Standard"},
    Choice{UiDensity::Compact, "compact", "Compact"},
    Choice{UiDensity::Comfortable, "comfortable", "Comfortable"},
};

void readChoice(const SettingsStore& settings, std::string_view key, const auto& choices, auto& selected)
{
    const auto saved = settings.getString(key, "");
    for (const auto& choice : choices) {
        if (saved == choice.key) {
            selected = choice.value;
            return;
        }
    }
}

constexpr std::size_t choiceIndex(const auto& choices, auto value)
{
    for (std::size_t i = 0; i < choices.size(); ++i) {
        if (choices[i].value == value)
            return i;
    }
    return 0;
}

template<class Control = ComboBox, class T, std::size_t N>
Control& field(FlexBox& body, const char* id, const char* label,
               const std::array<Choice<T>, N>& choices, T current)
{
    auto& row = body.emplace<FlexBox>(Direction::Row, 12);
    row.align = Align::Center;
    auto& name = row.emplace<Label>(label);
    name.preferred.width = 130;
    name.flexShrink = 0;
    std::vector<std::string> options;
    for (const auto& choice : choices)
        options.emplace_back(choice.label);
    auto& control = row.emplace<Control>(std::move(options), choiceIndex(choices, current));
    control.semanticId = id;
    control.accessibleName = label;
    control.flexGrow = 1;
    return control;
}
} // namespace

Preferences AppearanceDialog::loadPreferences()
{
    SettingsStore settings;
    Preferences result;
    readChoice(settings, "appearance/scheme", schemes, result.scheme);
    readChoice(settings, "appearance/interface", interfaces, result.style.interfaceStyle);
    readChoice(settings, "appearance/buttons", buttons, result.style.buttonStyle);
    readChoice(settings, "appearance/density", densities, result.style.density);
    return result;
}

AppearanceDialog::AppearanceDialog(Preferences initial)
    : ModalDialog("Appearance")
    , scheme_(field<SegmentedControl>(body, "appearance.scheme", "Color scheme", schemes, initial.scheme))
    , interface_(field(body, "appearance.interface", "Interface style", interfaces, initial.style.interfaceStyle))
    , buttons_(field(body, "appearance.buttons", "Button style", buttons, initial.style.buttonStyle))
    , density_(field(body, "appearance.density", "Density", densities, initial.style.density))
    , hint_(body.emplace<Label>("Changes appear in all windows. Cancel to undo.", 13))
{
    semanticId = "appearance";
    preferred.width = 480;
    body.gap = 12;
    hint_.wordWrap = true;
    hint_.semanticId = "appearance.hint";
    initialFocus = nuski::WeakRef<Widget>(scheme_);

    auto& reset = buttonBar.emplace<Button>("Restore defaults", ButtonVariant::Ghost);
    reset.semanticId = "appearance.reset";
    buttonBar.emplace<FlexBox>().flexGrow = 1;
    auto& cancel = buttonBar.emplace<Button>("Cancel");
    cancel.semanticId = "appearance.cancel";
    auto& saveButton = buttonBar.emplace<Button>("Save", ButtonVariant::Primary);
    saveButton.semanticId = "appearance.save";
    saveButton.isDefault = true;

    const nuski::WeakRef weak(*this);
    auto changed = [](AppearanceDialog& dialog, std::size_t) { dialog.preview.emit(dialog.selection()); };
    keep(scheme_.changed.connect(weak, changed));
    keep(interface_.changed.connect(weak, changed));
    keep(buttons_.changed.connect(weak, changed));
    keep(density_.changed.connect(weak, changed));
    keep(reset.clicked.connect(weak, &AppearanceDialog::restoreDefaults));
    keep(cancel.clicked.connect(weak, &AppearanceDialog::reject));
    keep(saveButton.clicked.connect(weak, &AppearanceDialog::save));
    keep(finished.connect([this, initial](bool accepted) {
        if (!accepted)
            preview.emit(initial);
    }));
}

Preferences AppearanceDialog::selection() const
{
    Preferences result;
    result.scheme = schemes[scheme_.currentIndex()].value;
    result.style.interfaceStyle = interfaces[interface_.currentIndex()].value;
    result.style.buttonStyle = buttons[buttons_.currentIndex()].value;
    result.style.density = densities[density_.currentIndex()].value;
    return result;
}

void AppearanceDialog::restoreDefaults()
{
    constexpr Preferences defaults;
    scheme_.select(choiceIndex(schemes, defaults.scheme));
    interface_.select(choiceIndex(interfaces, defaults.style.interfaceStyle));
    buttons_.select(choiceIndex(buttons, defaults.style.buttonStyle));
    density_.select(choiceIndex(densities, defaults.style.density));
}

void AppearanceDialog::save()
{
    SettingsStore settings;
    settings.setString("appearance/scheme", schemes[scheme_.currentIndex()].key);
    settings.setString("appearance/interface", interfaces[interface_.currentIndex()].key);
    settings.setString("appearance/buttons", buttons[buttons_.currentIndex()].key);
    settings.setString("appearance/density", densities[density_.currentIndex()].key);
    if (!settings.flush()) {
        hint_.accessibleName = "Could not save appearance. Check your settings folder and try again.";
        return;
    }
    accept();
}

bool AppearanceDialog::onKey(const KeyEvent& event, UiContext& ctx)
{
    if (event.key != nuski::window::Key::Return)
        return ModalDialog::onKey(event, ctx);
    save();
    return true;
}
