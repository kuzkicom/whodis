#include "Appearance.h"
#include "MainWindow.h"
#include "TestSupport.h"

#include <cstdlib>
#include <fstream>
#include <iterator>

#include <nuski/agent/agent_bridge.h>

using namespace JsonUtil;
using namespace nuski::ui;
using namespace nuski::window;

namespace {
std::filesystem::path selfPath;

void sendFrame(Object frame)
{
    frame["jsonrpc"] = "2.0";
    std::cout << toCompactJson(frame) << '\n' << std::flush;
}

// The helper echoes requests and accepts scripted replies in any order.
int fakeEngine(const char* protocol)
{
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto request = parseObject(line);
        if (!request)
            return 1;
        const auto method = getStringOr(*request, "method");
        const auto& id = request->at("id");
        if (method == "hello") {
            Object hello{{"protocol_version", std::atoi(protocol)}, {"engine_version", "test"}};
            if (std::string_view(protocol) == "6-features") {
                hello["capabilities"] = Array{"preview", "result_expiry", "active_changes"};
                hello["limits"] = Object{{"max_batch_items", 2}, {"max_workers", 3}, {"default_workers", 2}};
            }
            sendFrame({{"id", id}, {"result", std::move(hello)}});
        } else if (method == "deliver") {
            sendFrame(*getObject(*request, "params"));
            sendFrame({{"id", id}, {"result", Object{}}});
        } else if (method == "data.status")
            sendFrame({{"id", id}, {"result", Object{}}});
        else
            sendFrame({{"method", "progress"}, {"params", *request}});
    }
    return 0;
}

struct Request {
    std::string id;
    Object params;
};

struct Scene {
    nuski::EventLoop loop;
    MainWindowHost host{loop, true, false};
    MainWindow& main = *host.view();
    EngineClient& engine = main.engine();
    UiContext& ctx = host.session()->context();
    OverlayStack& stack = host.session()->root();
    LineEdit& target = get<LineEdit>("targetEdit");
    ClosableTabBar& tabs = get<ClosableTabBar>("investigationTabs");
    std::vector<Object> requests;
    nuski::ScopedConnection echo = engine.progressReceived.connect([this](const Object& data) {
        if (data.contains("method"))
            requests.push_back(data);
    });

    explicit Scene(const char* protocol = "6")
    {
#ifdef _WIN32
        REQUIRE(_putenv_s("WHODIS_MAIN_TEST_ENGINE", protocol) == 0);
#else
        REQUIRE(setenv("WHODIS_MAIN_TEST_ENGINE", protocol, 1) == 0);
#endif
        CHECK(!enabled("audit"));
        engine.setEnginePathForTesting(selfPath);
        engine.start();
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return engine.isReady(); }, 3000));
        REQUIRE(host.session()->renderFrame());
        CHECK(status() == "Engine test ready");
    }

    template<class T>
    T& get(std::string_view id)
    {
        auto* widget = dynamic_cast<T*>((stack.top() ? stack.top() : &main)->find(id));
        REQUIRE(widget);
        return *widget;
    }

    bool enabled(std::string_view id)
    {
        auto* action = main.actions().find(id);
        REQUIRE(action);
        return action->enabled;
    }

    void trigger(std::string_view id) { REQUIRE(main.actions().trigger(id)); }
    std::string_view status() { return get<StatusBar>("mainStatus").segmentText("message"); }

    void key(Key key, std::uint8_t mods = ModNone)
    {
        KeyEvent event;
        event.key = key;
        event.mods = mods;
        event.pressed = true;
        ctx.dispatch(stack, event);
    }

    void click(std::string_view id)
    {
        auto& button = get<Button>(id);
        REQUIRE(button.visible && button.states.enabled);
        button.activate(ctx);
    }

    Request request(std::string_view method)
    {
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return !requests.empty(); }, 3000));
        const auto data = requests.front();
        requests.erase(requests.begin());
        REQUIRE(getString(data, "method") == method);
        const auto* params = getObject(data, "params");
        return {getStringOr(data, "id"), params ? *params : Object{}};
    }

    void reply(const Request& req, Object result)
    {
        const auto ack = engine.request("deliver", {{"id", req.id}, {"result", std::move(result)}});
        bool done = false;
        auto connection = engine.responseReceived.connect([&](const auto& id, const auto&, const auto&) {
            if (id == ack)
                done = true;
        });
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return done; }, 3000));
    }

    void parse(std::string input, std::string kind = "registrable_domain", std::string echoed = {})
    {
        target.setText(input);
        auto req = request("parse");
        input = trimAscii(input);
        CHECK(getString(req.params, "input") == input);
        reply(req, {{"input", echoed.empty() ? input : echoed}, {"subject", Object{{"kind", kind}}}});
    }

    void finish(const Request& run, std::string token, bool raw = false)
    {
        const auto input = getStringList(run.params, "targets").at(0);
        Object report{{"schema_version", 6}, {"operation", run.params.at("operation")},
                      {"subject", Object{{"canonical", input}}}};
        if (getString(run.params, "operation") == "registration")
            report["registration"] = Object{{"object", Object{{"registrar", "Test Registrar"}}}};
        Object item{{"input", input}, {"report", report}, {"raw_omitted", raw}, {"raw_available", raw}};
        Object data{{"items", Array{item}}, {"token", token}};
        if (engine.supports("result_expiry")) {
            data["expires_at_ms"] = std::int64_t{4102444800000};
            if (token == "newest")
                data["evicted_tokens"] = Array{"oldest"};
        }
        reply(run, std::move(data));
    }

    void lookup(const std::string& name, std::string token)
    {
        parse(name);
        ctx.focus(&target);
        key(Key::Return);
        finish(request("run"), token);
        CHECK(main.currentToken() == token);
    }

    void pick(const std::filesystem::path& path)
    {
        main.setSaveFilePicker([this, path](const FileDialogOptions& options) {
            CHECK(options.defaultName == main.currentResult().currentTarget() + ".json");
            CHECK(options.filters.size() >= 6);
            return path.string();
        });
    }

    void audit(bool dark)
    {
        ctx.theme = Appearance::toThemeTokens(Appearance::themedPalette(Appearance::defaultLightPalette(), dark));
        nuski::agent::AgentBridge bridge(stack, ctx, 900, 640);
        REQUIRE(bridge.settle());
        REQUIRE(bridge.hasCoherentPixels());
        auto report = bridge.auditPassive();
        if (!report.violations.empty())
            std::cerr << report.toJson().serialize() << '\n';
        CHECK(!report.incomplete);
        CHECK(report.passed);
        CHECK(report.violations.empty());
    }
};

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file);
    return {std::istreambuf_iterator<char>(file), {}};
}

TEST_CASE("Eviction clears the old save action without discarding the displayed report")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s("6-features");
    s.lookup("old.example", "oldest");
    s.lookup("new.example", "newest");
    CHECK(s.enabled("saveCurrent"));
    s.trigger("back");
    CHECK(s.main.currentResult().currentTarget() == "old.example");
    CHECK(!s.enabled("saveCurrent") && !s.enabled("saveRedacted") && !s.enabled("changes"));
    CHECK(s.status().find("newer results") != std::string_view::npos);
    s.trigger("forward");
    CHECK(s.main.currentToken() == "newest" && s.enabled("saveCurrent") && s.enabled("changes"));
}

TEST_CASE("Changes selects the newest compatible baseline and copies only the redacted brief")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s("6-features");
    CHECK(!s.enabled("changes"));
    s.lookup("example.test", "active");
    REQUIRE(s.enabled("changes"));
    s.click("toolbar.changes");
    const auto find = s.request("snapshot.compatible");
    CHECK(getString(find.params, "token") == "active");
    Array candidates{Object{{"label", "Production"}, {"created_at", "2026-12-12T18:26:00.583950Z"}, {"id", "latest"}},
                     Object{{"label", "Older"}, {"created_at", "2026-11-11"}, {"id", "old"}}};
    s.reply(find, {{"scope", "example.test · registration"}, {"snapshots", candidates}});
    auto& baseline = s.get<DynamicComboBox>("diffBefore");
    CHECK(baseline.currentText().find("Production") != std::string::npos);
    CHECK(baseline.currentText().find("2026-12-12 18:26:00 UTC") != std::string::npos);
    CHECK(s.get<Label>("changeScope").accessibleName == "example.test · registration");
    auto check = s.request("check.run");
    CHECK(check.params.size() == 2);
    CHECK(getString(check.params, "token") == "active");
    CHECK(getString(check.params, "against") == "latest");
    const std::string brief = "Whodis · Comparison incomplete. 1 confirmed change.\nRegistration · 1";
    Object row{{"path", "/reports/example.test/registration/registration/object/registrar"},
               {"kind", "changed"}, {"before", Array{"Private Old"}}, {"after", Array{"Private New"}}};
    Object group{{"name", "Registration"}, {"rows", Array{0}}};
    Object display{{"summary", "Comparison incomplete. 1 confirmed change."},
                   {"brief", brief}, {"groups", Array{group}}};
    Object changes{{"changes", Array{row}}, {"warnings", Array{"DNS unavailable"}}};
    s.reply(check, {{"changes", changes}, {"display", display}});
    auto& grid = s.get<DataGridView>("diffTable");
    REQUIRE(grid.rowCount() == 2);
    CHECK(grid.row(0).isGroup && grid.row(0).cells[0].text == "Registration");
    CHECK(grid.row(1).cells[2].text == "Private Old");
    CHECK(grid.row(1).cells[3].text == "Private New");
    CHECK(s.get<Label>("auditStatus").accessibleName.find("DNS unavailable") != std::string::npos);
    s.audit(false);
    s.audit(true);
    s.click("copyChanges");
    CHECK(s.ctx.paste() == brief);
    baseline.select(1);
    CHECK(grid.rowCount() == 0 && !s.get<Button>("copyChanges").states.enabled);
    check = s.request("check.run");
    CHECK(getString(check.params, "against") == "old");
    Object dns{{"path", "/reports/example.test/inspect/dns/inventory/records"}, {"kind", "added"},
               {"after", Array{R"({"name":"example.test","type":"MX","value":"mail.example.test"})"}}};
    s.reply(check, {{"changes", Object{{"changes", Array{dns}}}},
                    {"display", Object{{"summary", "1 confirmed change."}}}});
    REQUIRE(grid.rowCount() == 1);
    CHECK(grid.row(0).cells[3].text == "MX  example.test  mail.example.test");
    s.engine.resultUnavailable.emit("active", "Result expired.");
    CHECK(!baseline.states.enabled && !s.get<Button>("saveSnapshot").states.enabled);
    CHECK(s.get<Label>("changeScope").accessibleName.find("again") != std::string::npos);
    s.click("auditClose");
    CHECK(!s.enabled("changes"));
    CHECK(s.main.currentResult().currentTarget() == "example.test");
    CHECK(s.requests.empty());
    s.click("runAgain");
    const auto again = s.request("run");
    CHECK(getString(again.params, "operation") == "registration");
    CHECK(getStringList(again.params, "targets") == std::vector<std::string>{"example.test"});
    s.finish(again, "refreshed");
    CHECK(s.enabled("changes") && !s.get<Button>("runAgain").visible);
}

TEST_CASE("Changes is opt-in, handles an empty store, and never falls back to live replay")
{
    WhodisTest::TempSettingsGuard settings;
    {
        Scene legacy;
        legacy.lookup("example.test", "legacy");
        CHECK(!legacy.enabled("changes") && !legacy.get<Button>("toolbar.changes").visible);
    }
    Scene s("6-features");
    s.lookup("example.test", "active");
    s.trigger("changes");
    s.reply(s.request("snapshot.compatible"), {{"snapshots", Array{}}, {"scope", "example.test · registration"}});
    CHECK(s.get<Label>("auditStatus").accessibleName.find("No compatible snapshot") != std::string::npos);
    CHECK(!s.get<Button>("copyChanges").states.enabled && s.requests.empty());
    s.get<LineEdit>("snapshotLabel").setText(" production ");
    s.click("saveSnapshot");
    const auto save = s.request("snapshot.save");
    CHECK(getString(save.params, "token") == "active");
    CHECK(getString(save.params, "label") == "production");
    s.reply(save, {{"id", "created"}});
    CHECK(s.get<Label>("auditStatus").accessibleName.find("Snapshot saved") != std::string::npos);
    CHECK(!s.get<Button>("saveSnapshot").states.enabled && s.requests.empty());
    s.click("auditClose");
    s.trigger("changes");
    const auto pending = s.request("snapshot.compatible");
    s.click("auditClose");
    CHECK(getString(s.request("cancel").params, "request_id") == pending.id);
    s.reply(pending, {{"snapshots", Array{Object{{"id", "stale"}}}}});
    CHECK(s.requests.empty() && !s.stack.top());
}

TEST_CASE("Privacy preview follows the selected operation and ignores stale replies")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s("6-features");
    s.click("togglePrivacyPreview");
    auto first = s.request("preview");
    CHECK(!first.params.contains("targets"));
    CHECK(getString(first.params, "operation") == "registration");
    auto& mode = s.get<DynamicComboBox>("previewOperation");
    REQUIRE(mode.selectByData("investigate"));
    auto second = s.request("preview");
    CHECK(!second.params.contains("targets"));
    CHECK(getString(second.params, "operation") == "investigate");
    const std::string summary = "Possible contacts · Registration, DNS and target services\n"
                                "Optional services · None\nLocal · Temporary in-memory results";
    s.reply(second, {{"summary", summary}});
    s.reply(first, {{"summary", "Out of date"}});
    CHECK(s.get<WrappedTextView>("previewDescription").text() == summary);
    CHECK(s.requests.empty());
    s.audit(false);
    s.audit(true);
    s.click("closePreview");
    CHECK(!s.get<FlexBox>("privacyPreview").visible);
}

TEST_CASE("Stale validation, DNS-only subjects, busy requests and independent save destinations")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    CHECK(!s.get<Button>("togglePrivacyPreview").visible);
    s.target.setText("first.example");
    auto stale = s.request("parse");
    s.target.setText("");
    s.reply(stale, {{"input", "first.example"}, {"subject", Object{{"kind", "registrable_domain"}}}});
    CHECK(s.target.tooltip.empty());
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("_service.example.com", "dns_name");
    CHECK(s.enabled("dns.compare") && !s.enabled("dns.transfer"));
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("example.com", "registrable_domain", "first.example");
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("first.example");
    s.key(Key::Return);
    REQUIRE(s.target.readOnly);
    CHECK(s.get<ProgressBar>("operationProgress").indeterminate());
    s.main.currentResult().investigateRequested.emit("ignored.example");
    CHECK(s.target.text() == "first.example");
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "registration");
    CHECK(!run.params.contains("investigation"));
    s.finish(run, "one");
    CHECK(s.status() == "Operation complete.");
    CHECK(s.enabled("saveCurrent") && s.enabled("copyFullResultAction"));
    s.pick(settings.dir() / "one.YML");
    s.key(Key::S, ModCtrl);
    auto one = s.request("export");
    CHECK(getString(one.params, "format") == "yaml");
    s.pick(settings.dir() / "two.md");
    s.click("toolbar.saveCurrent");
    auto two = s.request("export");
    CHECK(getString(two.params, "format") == "markdown");
    s.reply(two, {{"content", "second"}});
    s.reply(one, {{"content", "first"}});
    CHECK(readFile(settings.dir() / "one.YML") == "first");
    CHECK(readFile(settings.dir() / "two.md") == "second");
}

TEST_CASE("Copy Selection follows query and result selections without an intervening frame")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup("first.example", "one");
    REQUIRE(!s.enabled("copySelectionAction"));
    s.target.select(0, 5);
    s.key(Key::C, ModCtrl);
    CHECK(s.status() == "Copied selection.");
    CHECK(s.ctx.paste() == "first");
    s.trigger("copyFullResultAction");
    CHECK(s.ctx.paste() == s.main.currentResult().fullResultText());
    s.key(Key::Right);
    REQUIRE(!s.enabled("copySelectionAction"));
    s.key(Key::A, ModCtrl);
    CHECK(s.enabled("copySelectionAction"));
    CHECK(s.get<Button>("toolbar.copySelectionAction").states.enabled);
    s.key(Key::C, ModCtrl);
    CHECK(s.status() == "Copied selection.");
    CHECK(s.ctx.paste() == "first.example");

    s.key(Key::Right);
    REQUIRE(!s.enabled("copySelectionAction"));
    auto& grid = s.get<DataGridView>("overviewTree");
    std::size_t row = 0;
    while (row < grid.rowCount() && grid.row(row).cells.at(0).text != "Registrar")
        ++row;
    REQUIRE(row < grid.rowCount());
    grid.selectCell(row, 1);
    REQUIRE(s.main.currentResult().selectionText() == "Test Registrar");
    CHECK(s.enabled("copySelectionAction"));
    s.key(Key::C, ModCtrl);
    CHECK(s.ctx.paste() == "Test Registrar");
    s.ctx.focus(&grid);
    s.ctx.copy("");
    s.key(Key::C, ModCtrl);
    CHECK(s.ctx.paste() == "Test Registrar");
}

TEST_CASE("Whitespace around a valid target does not restart validation after lookup")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup(" example.com ", "one");
    CHECK(s.main.currentResult().currentTarget() == "example.com");
    CHECK(s.target.text() == " example.com ");
    CHECK(s.enabled("dns.transfer"));
    CHECK(!WhodisTest::waitUntil(s.loop, [&] { return !s.requests.empty(); }, 350));
    CHECK(s.status() == "Operation complete.");
}

TEST_CASE("DNS transfer requires confirmation and DNS tools dispatch their own operations")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.parse("example.com");
    s.trigger("dns.transfer");
    auto* prompt = dynamic_cast<ConfirmDialog*>(s.stack.top());
    REQUIRE(prompt);
    prompt->reject();
    CHECK(!s.stack.top());
    CHECK(!s.target.readOnly);
    s.trigger("dns.transfer");
    prompt = dynamic_cast<ConfirmDialog*>(s.stack.top());
    REQUIRE(prompt);
    prompt->accept();
    CHECK(!s.stack.top());
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "dns.transfer");
    CHECK(run.params.at("targets") == Value(Array{"example.com"}));
    s.finish(run, "transfer");
    for (auto operation : {"dns.compare", "dns.trace"}) {
        s.trigger(operation);
        run = s.request("run");
        CHECK(getString(run.params, "operation") == operation);
        s.finish(run, operation);
    }
}

TEST_CASE("DNS chips, subject defaults, custom types and per-tab resolver settings")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    auto& bar = s.get<FlexBox>("dnsWorkbench");
    CHECK(!bar.visible);
    s.click("dnsQuery");
    CHECK(bar.visible);
    for (const std::string type : {"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "HTTPS", "DNSKEY", "DS", "TLSA", "PTR"})
        CHECK(s.get<Button>("dnsType" + type).accessibleName == type);
    s.parse("192.0.2.1", "ip");
    CHECK(s.get<Button>("dnsTypePTR").states.checked);
    s.click("runDNS");
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "dns.query");
    CHECK(getObject(run.params, "dns")->at("types") == Value(Array{"PTR"}));
    s.finish(run, "ip");
    s.parse("example.com");
    CHECK(!s.get<Button>("dnsTypePTR").states.checked);
    s.click("runDNS");
    run = s.request("run");
    CHECK(getObject(run.params, "dns")->at("types") == Value(Array{"A", "AAAA"}));
    s.finish(run, "domain");
    s.click("dnsTypeTXT");
    auto& custom = s.get<LineEdit>("dnsCustomTypes");
    custom.setText("srv, txt NAPTR");
    auto& resolver = s.get<EditableComboBox>("dnsResolver");
    resolver.setText("system");
    s.click("dnssecToggle");
    s.ctx.focus(&custom);
    s.key(Key::Return);
    run = s.request("run");
    const auto& dns = *getObject(run.params, "dns");
    CHECK(dns.at("types") == Value(Array{"A", "AAAA", "TXT", "SRV", "NAPTR"}));
    CHECK(dns.at("resolvers") == Value(Array{"system"}));
    CHECK(getBoolOr(*getObject(dns, "edns"), "dnssec"));
    s.finish(run, "custom");
    for (auto id : {"dnsTypeA", "dnsTypeAAAA", "dnsTypeTXT"})
        s.click(id);
    custom.setText("");
    s.click("runDNS");
    CHECK(s.status() == "Select or enter at least one DNS record type.");
    custom.setText("srv");
    s.key(Key::T, ModCtrl);
    CHECK(!bar.visible && custom.text().empty() && resolver.text() == "Advanced default");
    s.tabs.select(0);
    CHECK(bar.visible && custom.text() == "srv" && resolver.text() == "system");
    CHECK(s.get<CheckBox>("dnssecToggle").states.checked);
    s.target.setText("");
    CHECK(!s.get<Button>("runDNS").states.enabled);
    s.click("dnsQuery");
    CHECK(!bar.visible);
}

TEST_CASE("History shortcuts and privacy export use the active entry")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup("first.example", "one");
    s.lookup("second.example", "two");
    s.key(Key::Left, ModAlt);
    CHECK(s.main.currentResult().currentTarget() == "first.example");
    CHECK(s.target.text() == "first.example");
    s.key(Key::Right, ModAlt);
    CHECK(s.main.currentToken() == "two");
    s.key(Key::T, ModCtrl);
    CHECK(s.tabs.tabCount() == 2 && s.target.text().empty());
    s.lookup("third.example", "three");
    s.tabs.select(0);
    CHECK(s.target.text() == "second.example");
    s.key(Key::Left, ModAlt);
    s.pick(settings.dir() / "private.json");
    s.trigger("saveRedacted");
    auto save = s.request("export");
    CHECK(getString(save.params, "token") == "one");
    CHECK(getBoolOr(save.params, "privacy_redact"));
    s.reply(save, {{"content", "redacted"}});
    CHECK(readFile(settings.dir() / "private.json") == "redacted");
    s.key(Key::W, ModCtrl);
    CHECK(s.tabs.tabCount() == 1 && s.target.text() == "third.example");
    s.key(Key::W, ModCtrl);
    CHECK(s.tabs.tabCount() == 1 && s.target.text().empty());
    CHECK(!s.enabled("saveCurrent") && !s.enabled("saveRedacted"));
}

TEST_CASE("Background pivot and raw replies stay with the original tab")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.main.currentResult().pivotRequested.emit("mail.example", "inspect");
    REQUIRE(s.tabs.tabCount() == 2);
    auto& result = s.main.currentResult();
    s.tabs.select(0);
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "inspect");
    s.finish(run, "background", true);
    auto raw = s.request("raw");
    CHECK(!result.hasRawSource());
    CHECK(getString(raw.params, "token") == "background");
    s.reply(raw, {{"token", "background"}, {"raw_sources", Array{Object{{"content", "source"}}}}});
    CHECK(result.currentRawSource() == "source");
    CHECK(s.tabs.currentIndex() == 0 && !s.main.currentResult().hasRawSource());
    s.tabs.select(1);
    CHECK(s.target.text() == "mail.example");
    auto path = settings.dir() / "out.raw.txt";
    s.pick(path);
    s.trigger("saveRedacted");
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->accessibleName == "Could not save");
    s.stack.close(s.ctx);
    CHECK(!std::filesystem::exists(path));
    s.trigger("saveCurrent");
    CHECK(readFile(path) == "source");
    result.pivotRequested.emit("192.0.2.1", "dns.query");
    CHECK(s.get<Widget>("dnsWorkbench").visible);
    auto query = s.request("run");
    CHECK(getObject(query.params, "dns")->at("types") == Value(Array{"PTR"}));
    s.key(Key::W, ModCtrl);
    CHECK(getString(s.request("cancel").params, "request_id") == query.id);
    s.engine.engineUnavailable.emit("offline");
    CHECK(s.main.currentToken().empty());
}

TEST_CASE("Saved opt-ins are ignored and resetting network policy preserves session enrichments")
{
    WhodisTest::TempSettingsGuard settings;
    Object options{{"timeout_ms", 23000}, {"network_policy", Object{{"allow_private", true}}},
                   {"enrichments", Array{"legacy"}}, {"refresh_bootstrap", true},
                   {"investigation", Object{{"enrichments", Array{"ct", "otx", "rpki"}}}}};
    Object values{{"advanced/options", options}, {"main/geometry", Array{1000, 710}}};
    REQUIRE(nuski::core::AtomicFile::write(settings.settingsPath(),
        toCompactJson(Object{{"schema_version", 1}, {"values", values}})));
    Scene s;
    CHECK(s.host.session()->window().logicalWidth() == 1000);
    auto& advanced = s.main.advanced();
    auto& banner = s.get<Widget>("networkPolicyBanner");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    CHECK(getNumberOr(advanced.options(), "timeout_ms") == 23000);
    CHECK(!advanced.options().contains("refresh_bootstrap"));
    CHECK(!getObject(advanced.options(), "investigation")->contains("enrichments"));
    s.trigger("advanced");
    s.click("allowPrivateNetworkCheck");
    s.click("advanced.cancel");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    s.click("toolbar.advanced");
    s.click("allowPrivateNetworkCheck");
    s.click("ctEnrichmentCheck");
    s.click("dnssec");
    s.click("advanced.ok");
    CHECK(banner.visible && advanced.hasNonDefaultNetworkPolicy());
    CHECK(s.get<CheckBox>("dnssecToggle").states.checked);
    s.click("dnsQuery");
    REQUIRE(banner.visible && s.get<Widget>("dnsWorkbench").visible);
    s.audit(false);
    s.audit(true);
    s.click("resetNetworkPolicy");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    CHECK(getObject(advanced.options(), "investigation")->at("enrichments") == Value(Array{"ct"}));
    const auto stored = SettingsStore().getAdvancedOptions();
    REQUIRE(stored && isObject(*stored));
    CHECK(!hasKey(*stored, "network_policy"));
    CHECK(!getObject(*asObject(*stored), "investigation")->contains("enrichments"));
}

TEST_CASE("Appearance previews across open windows and Escape, Close and Cancel undo the preview")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.trigger("batch");
    auto* first = s.main.batchWindow()->session();
    s.trigger("batch");
    auto* second = s.main.batchWindow()->session();
    s.trigger("help");
    auto* help = s.main.helpWindow().session();
    REQUIRE(first && second && first != second && help);
    const auto light = s.ctx.theme.window;
    s.key(Key::K, ModCtrl);
    s.get<LineEdit>("paletteQuery").setText("Appearance");
    s.key(Key::Return);
    REQUIRE(s.stack.top() && s.stack.top()->semanticId == "appearance");
    s.get<SegmentedControl>("appearance.scheme").select(2);
    s.get<ComboBox>("appearance.interface").select(4);
    s.get<ComboBox>("appearance.buttons").select(3);
    s.get<ComboBox>("appearance.density").select(2);
    for (auto* session : {s.host.session(), first, second, help}) {
        CHECK(session->context().theme.window == Appearance::fromHex("#171b20"));
        CHECK(session->context().style.interfaceStyle == InterfaceStyle::HighContrast);
        CHECK(session->context().style.buttonStyle == ButtonStylePreset::Pill);
        CHECK(session->context().style.density == UiDensity::Comfortable);
    }
    CHECK(!SettingsStore().contains("appearance/scheme"));
    s.audit(true);
    s.key(Key::Escape);
    REQUIRE(!s.stack.top());
    for (auto* session : {s.host.session(), first, second, help}) {
        CHECK(session->context().theme.window == light);
        CHECK(session->context().style == Appearance::Preferences{}.style);
    }
    s.main.batchWindow()->close();
    for (auto id : {"appearance/close", "appearance.cancel"}) {
        s.trigger("appearance");
        s.get<ComboBox>("appearance.buttons").select(5);
        REQUIRE(s.host.session()->renderFrame());
        s.click(id);
        CHECK(!s.stack.top());
        CHECK(s.ctx.style == Appearance::Preferences{}.style);
        CHECK(!SettingsStore().contains("appearance/buttons"));
    }
}

TEST_CASE("Saved appearance survives restart and defaults remain a preview until saved")
{
    WhodisTest::TempSettingsGuard settings;
    {
        Scene s;
        CHECK(s.ctx.style == Appearance::Preferences{}.style);
        s.trigger("appearance");
        CHECK(s.get<ComboBox>("appearance.interface").value == "Desktop");
        CHECK(s.get<ComboBox>("appearance.buttons").value == "Compact");
        s.get<SegmentedControl>("appearance.scheme").select(2);
        s.get<ComboBox>("appearance.interface").select(0);
        s.get<ComboBox>("appearance.buttons").select(0);
        s.get<ComboBox>("appearance.density").select(1);
        s.click("appearance.save");
        REQUIRE(!s.stack.top());
        CHECK(SettingsStore().getString("appearance/buttons") == "classic");
        s.trigger("batch");
        s.trigger("help");
        CHECK(s.main.batchWindow()->session()->appearance() == s.host.session()->appearance());
        CHECK(s.main.helpWindow().session()->appearance() == s.host.session()->appearance());
    }
    Scene s;
    const auto saved = s.host.session()->appearance();
    CHECK(saved.scheme == Appearance::ColorScheme::Dark);
    CHECK(saved.style.interfaceStyle == InterfaceStyle::Standard);
    CHECK(saved.style.buttonStyle == ButtonStylePreset::Classic);
    CHECK(saved.style.density == UiDensity::Compact);
    s.trigger("appearance");
    CHECK(s.get<ComboBox>("appearance.buttons").value == "Classic");
    s.click("appearance.reset");
    CHECK(s.host.session()->appearance() == Appearance::Preferences{});
    CHECK(s.get<ComboBox>("appearance.interface").value == "Desktop");
    CHECK(s.get<ComboBox>("appearance.buttons").value == "Compact");
    s.audit(false);
    s.click("appearance.cancel");
    CHECK(s.host.session()->appearance() == saved);
    s.trigger("appearance");
    s.click("appearance.reset");
    s.click("appearance.save");
    CHECK(SettingsStore().getString("appearance/scheme") == "system");
    CHECK(SettingsStore().getString("appearance/interface") == "desktop");
    CHECK(SettingsStore().getString("appearance/buttons") == "compact");
    CHECK(SettingsStore().getString("appearance/density") == "standard");
}

TEST_CASE("A failed appearance save leaves the preview open and cancellable")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.trigger("appearance");
    s.get<ComboBox>("appearance.buttons").select(2);
    // A regular file in place of the parent directory also fails for privileged test users.
    REQUIRE(nuski::core::AtomicFile::write(settings.dir() / "file", "blocked"));
    SettingsStore::setOverridePath(settings.dir() / "file" / "settings.json");
    s.click("appearance.save");
    REQUIRE(s.stack.top());
    CHECK(s.get<Label>("appearance.hint").accessibleName.find("Could not save") != std::string::npos);
    CHECK(s.ctx.style.buttonStyle == ButtonStylePreset::Soft);
    s.click("appearance.cancel");
    CHECK(s.ctx.style == Appearance::Preferences{}.style);
}

TEST_CASE("Batch closes independently and main close releases secondary windows")
{
    WhodisTest::TempSettingsGuard settings;
    SettingsStore store;
    store.setValue("main/geometry", Array{639, 800});
    REQUIRE(store.flush());
    Scene s("5");
    CHECK(!s.enabled("audit"));
    CHECK(s.host.session()->window().logicalWidth() == 900);
    s.key(Key::B, ModCtrl);
    auto* batch = s.main.batchWindow();
    REQUIRE(batch && batch->view());
    nuski::WeakRef first(*batch->view());
    batch->close();
    CHECK(!first.alive() && s.host.view() == &s.main);
    s.lookup("test.example", "five");
    CHECK(s.enabled("saveCurrent") && !s.enabled("saveRedacted"));
    s.click("openBatch");
    nuski::WeakRef second(*s.main.batchWindow()->view());
    s.key(Key::F1);
    REQUIRE(s.main.helpWindow().isOpen());
    nuski::WeakRef help(*s.main.helpWindow().dialog());
    s.host.close();
    CHECK(!second.alive() && !help.alive());
    CHECK(SettingsStore().getValue("main/geometry") == Value(Array{900, 640}));
}

TEST_CASE("About shows version and license notices and Ctrl+Q requests a window close")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.trigger("about");
    auto* about = dynamic_cast<ModalDialog*>(s.stack.top());
    REQUIRE(about && about->accessibleName == "About Whodis");
    REQUIRE(!about->body.children().empty());
    const auto& text = about->body.children().front()->accessibleName;
    CHECK(text.find("Whodis " WHODIS_GUI_VERSION) != std::string::npos);
    CHECK(text.find("MIT ©") != std::string::npos);
    CHECK(text.find("Nuski") != std::string::npos);
    CHECK(text.find("Unicode License v3") != std::string::npos);
    s.stack.close(s.ctx);
    int requests = 0;
    auto connection = s.main.closeRequested.connect([&] { ++requests; });
    s.key(Key::Q, ModCtrl);
    CHECK(requests == 1);
}

TEST_CASE("Command palette, comparison, snapshot and help workflows pass both theme audits")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    CHECK(!s.enabled("compareTabs"));
    s.lookup("one.example", "one");
    s.key(Key::T, ModCtrl);
    s.lookup("two.example", "two");
    REQUIRE(s.enabled("compareTabs"));
    s.key(Key::K, ModCtrl);
    auto& search = s.get<LineEdit>("paletteQuery");
    auto& list = s.get<DataGridView>("paletteCommands");
    search.setText("Command Palette");
    CHECK(list.rowCount() == 0);
    search.setText("Recent ·");
    REQUIRE(list.rowCount() == 2);
    CHECK(list.row(0).cells.at(0).text == "Recent · two.example");
    search.setText("Compare Tabs");
    s.key(Key::Return);
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->semanticId == "compareDialog");
    s.click("compareClose");
    s.trigger("audit");
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->semanticId == "snapshotAuditDialog");
    s.reply(s.request("snapshot.list"), {{"snapshots", Array{}}});
    s.click("auditClose");
    s.key(Key::F1);
    REQUIRE(s.main.helpWindow().isOpen());
    CHECK(s.main.helpWindow().dialog()->topicCount() > 0);
    s.main.helpWindow().closeWindow();
    REQUIRE(!s.stack.top());
    s.audit(false);
    s.audit(true);
}
} // namespace

int main(int, char** argv)
{
    if (auto* version = std::getenv("WHODIS_MAIN_TEST_ENGINE"))
        return fakeEngine(version);
    selfPath = std::filesystem::absolute(argv[0]);
    return WhodisTest::runAllTests();
}
