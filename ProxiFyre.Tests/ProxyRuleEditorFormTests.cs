using NUnit.Framework;
using ProxiFyre.Configuration;
using ProxiFyreUI.Forms;
using ProxiFyreUI.Infrastructure;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class ProxyRuleEditorFormTests
    {
        [Test]
        public void EnabledCatchAllIsReportedOnlyWhenAnEnabledRuleFollows()
        {
            // Matches the validator's CATCH_ALL_NOT_LAST, which considers only enabled rules.
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(true, true, false, false), Is.Null);
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(true, true, true, false), Is.Null);
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(true, true, true, true),
                Does.Contain("shadows every rule after it"));
        }

        [Test]
        public void TheEditorSaysWhatTheValidatorSaysAboutACatchAllThatIsNotLast()
        {
            foreach (var inheritance in new[] { false, true })
            {
                Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(true, true, true, true, inheritance),
                    Is.EqualTo("Warning: " + ConfigurationValidator.CatchAllNotLastMessage(inheritance)));
            }

            // With includeChildren in use the catch-all is applied after every other rule.
            var withInheritance = ProxyRuleEditorForm.CatchAllOrderingWarning(true, true, true, true, true);
            Assert.That(withInheritance, Does.Contain("applied after every other rule"));
            Assert.That(withInheritance, Does.Not.Contain("will shadow all later enabled rules"));

            // The same message the validator reports for the configuration.
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            var catchAll = TestModels.ValidRule();
            catchAll.AppNames = new List<string> { string.Empty };
            configuration.Proxies.Insert(0, catchAll);
            var issue = new ConfigurationValidator().Validate(configuration).Issues
                .First(i => i.Code == "CATCH_ALL_NOT_LAST");
            Assert.That(withInheritance, Is.EqualTo("Warning: " + issue.Message));
        }

        [Test]
        public void ADuplicatedRuleDoesNotKeepFlagsIgnoredWhenTheOriginalWasLoaded()
        {
            var rule = TestModels.ValidRule();
            rule.Id = "keep";
            rule.IgnoredEnabledFlag = "[true]";
            rule.IgnoredIncludeChildrenFlag = "\"yes\"";
            rule.IncludeChildren = true;

            var copy = MainForm.CreateRuleCopy(rule);

            Assert.That(copy.Id, Is.Null);
            Assert.That(copy.IgnoredEnabledFlag, Is.Null);
            Assert.That(copy.IgnoredIncludeChildrenFlag, Is.Null);
            Assert.That(copy.IncludeChildren, Is.True, "the effective value is copied");
            Assert.That(rule.IgnoredIncludeChildrenFlag, Is.EqualTo("\"yes\""), "the original is untouched");
        }

        [Test]
        public void DisabledCatchAllBeforeOtherRulesWarnsAboutReenablingAndOlderVersions()
        {
            var warning = ProxyRuleEditorForm.CatchAllOrderingWarning(false, true, true, false);
            Assert.That(warning, Does.Contain("disabled catch-all"));
            Assert.That(warning, Does.Contain("2.7.0 or earlier"));
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(false, true, true, true), Is.EqualTo(warning));
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(false, true, false, false), Is.Null);
        }

        [Test]
        public void RuleThatIsNotACatchAllHasNoOrderingWarning()
        {
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(true, false, true, true), Is.Null);
            Assert.That(ProxyRuleEditorForm.CatchAllOrderingWarning(false, false, true, true), Is.Null);
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void DisablingTheDnsProxyRuleIsBlockedInTheEditor()
        {
            var disabled = TestModels.ValidRule();
            disabled.Enabled = false;
            using (var dnsProxy = new ProxyRuleEditorForm(disabled, 0, null, true))
            using (var otherRule = new ProxyRuleEditorForm(disabled, 0, null, false))
            using (var enabledDnsProxy = new ProxyRuleEditorForm(TestModels.ValidRule(), 0, null, true))
            {
                Assert.That(Find<Button>(dnsProxy, "okButton").Enabled, Is.False);
                Assert.That(Find<Label>(dnsProxy, "validationLabel").Text,
                    Does.Contain(ProxyRuleEditorForm.DisabledDnsProxyMessage));
                Assert.That(Find<Label>(otherRule, "validationLabel").Text,
                    Does.Not.Contain(ProxyRuleEditorForm.DisabledDnsProxyMessage));
                Assert.That(Find<Label>(enabledDnsProxy, "validationLabel").Text,
                    Does.Not.Contain(ProxyRuleEditorForm.DisabledDnsProxyMessage));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void IgnoredEnabledFlagIsReportedUntilTheUserSetsEnabled()
        {
            var rule = TestModels.ValidRule();
            rule.IgnoredEnabledFlag = @"""enabled"":0";
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var label = Find<Label>(editor, "validationLabel");
                Assert.That(label.Text, Does.Contain(rule.IgnoredEnabledFlag));

                var enabled = Find<CheckBox>(editor, "enabledCheckBox");
                enabled.Checked = false;
                enabled.Checked = true;
                Assert.That(label.Text, Does.Not.Contain(rule.IgnoredEnabledFlag));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void IncludeChildrenCheckBoxLoadsAndSavesTheFlag()
        {
            var rule = TestModels.ValidRule();
            rule.IncludeChildren = true;
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var includeChildren = Find<CheckBox>(editor, "includeChildrenCheckBox");
                Assert.That(includeChildren.Checked, Is.True);
                Assert.That(editor.BuildCandidate().IncludeChildren, Is.True);
                includeChildren.Checked = false;
                Assert.That(editor.BuildCandidate().IncludeChildren, Is.False);
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void IgnoredIncludeChildrenFlagIsReportedUntilTheUserSetsIt()
        {
            var rule = TestModels.ValidRule();
            rule.IgnoredIncludeChildrenFlag = @"""includeChildren"":""on""";
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var label = Find<Label>(editor, "validationLabel");
                Assert.That(label.Text, Does.Contain(rule.IgnoredIncludeChildrenFlag));

                Find<CheckBox>(editor, "includeChildrenCheckBox").Checked = true;
                Assert.That(label.Text, Does.Not.Contain(rule.IgnoredIncludeChildrenFlag));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void NamedEntriesBesideTheCatchAllAreRedundantOnlyWhileNoRuleUsesIncludeChildren()
        {
            // Rule 2 of: rule 1 "codex" with includeChildren, rule 2 ["", "node"]. The "node" entry
            // sends codex's node child to rule 2, so it is not redundant.
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "", "node" };
            rule.IncludeChildren = false;

            using (var alone = new ProxyRuleEditorForm(rule, 1, null, false, false))
            using (var besideInheritance = new ProxyRuleEditorForm(rule, 1, null, false, true))
            {
                Assert.That(Find<Label>(alone, "validationLabel").Text, Does.Contain("redundant"));
                Assert.That(Find<Label>(besideInheritance, "validationLabel").Text, Does.Not.Contain("redundant"));

                // includeChildren on the edited rule itself also makes the entries count.
                Find<CheckBox>(alone, "includeChildrenCheckBox").Checked = true;
                Assert.That(Find<Label>(alone, "validationLabel").Text, Does.Not.Contain("redundant"));
            }
        }

        [Test]
        [Apartment(System.Threading.ApartmentState.STA)]
        public void TogglingARuleInTheGridUpdatesTheChildProcessesMarker()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            var workspace = new ProxiFyreUI.Infrastructure.ConfigurationWorkspace();
            typeof(ProxiFyreUI.Infrastructure.ConfigurationWorkspace)
                .GetProperty("Configuration", BindingFlags.Public | BindingFlags.Instance)
                .SetValue(workspace, configuration);

            using (var form = new MainForm(new UiSettingsStore(), new EngineLocator(),
                new ProxiFyreServiceController(), workspace, new LogTailer(), new DiagnosticsBuilder()))
            {
                var grid = (DataGridView)typeof(MainForm)
                    .GetField("routingGrid", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(form);
                var refreshGrid = typeof(MainForm).GetMethod("RefreshRoutingGrid",
                    BindingFlags.NonPublic | BindingFlags.Instance, null, new[] { typeof(int) }, null);
                var refreshStates = typeof(MainForm).GetMethod("RefreshRoutingRowStates",
                    BindingFlags.NonPublic | BindingFlags.Instance);
                refreshGrid.Invoke(form, new object[] { -1 });
                var cell = grid.Rows[0].Cells["applicationsColumn"];
                Assert.That(cell.Value, Is.EqualTo("codex (+ child processes)"));

                // Setting the Enabled check box cell raises CellValueChanged, which runs the form's
                // real RoutingGrid_CellValueChanged handler: it changes the rule and refreshes the
                // row states in place (not the whole grid).
                grid.Rows[0].Cells[0].Value = false;
                Assert.That(configuration.Proxies[0].Enabled, Is.False, "the handler changed the rule");
                Assert.That(cell.Value, Is.EqualTo("codex"), "disabled: the flag has no effect");
                Assert.That(grid.Rows[0].Cells[0].Value, Is.EqualTo(false));
                Assert.That(grid.Rows[0].Cells["applicationsColumn"], Is.SameAs(cell),
                    "the row and its cell were not rebuilt");

                grid.Rows[0].Cells[0].Value = true;
                Assert.That(configuration.Proxies[0].Enabled, Is.True);
                Assert.That(cell.Value, Is.EqualTo("codex (+ child processes)"), "enabled again");

                // The refresh the handler calls also repairs a rule changed from outside the grid.
                configuration.Proxies[0].Enabled = false;
                refreshStates.Invoke(form, null);
                Assert.That(cell.Value, Is.EqualTo("codex"));
            }
        }

        [Test]
        public void TheGridMarksOnlyRulesOnWhichIncludeChildrenHasAnEffect()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "codex" };
            Assert.That(MainForm.FormatIncludeChildren(rule), Is.Empty, "flag off");

            rule.IncludeChildren = true;
            Assert.That(MainForm.FormatIncludeChildren(rule), Is.EqualTo(" (+ child processes)"));

            rule.AppNames = new List<string> { "" };
            Assert.That(MainForm.FormatIncludeChildren(rule), Is.Empty, "catch-all only");

            rule.AppNames = new List<string> { "codex" };
            rule.Enabled = false;
            Assert.That(MainForm.FormatIncludeChildren(rule), Is.Empty, "disabled");
            Assert.That(MainForm.FormatIncludeChildren(null), Is.Empty);
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void AddingARuleCountsIncludeChildrenOnTheExistingRules()
        {
            // Existing rule 1: "codex" with includeChildren. The new rule ["", "node"] sends codex's
            // node child to its own proxy, so its "node" entry is not redundant.
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;

            using (var editor = MainForm.CreateAddRuleEditor(configuration))
            {
                Assert.That(editor.Text, Is.EqualTo("Add proxy rule"));
                SetCatchAllWithNode(editor);
                Assert.That(Find<Label>(editor, "validationLabel").Text, Does.Not.Contain("redundant"));
            }

            configuration.Proxies[0].IncludeChildren = false;
            using (var editor = MainForm.CreateAddRuleEditor(configuration))
            {
                SetCatchAllWithNode(editor);
                Assert.That(Find<Label>(editor, "validationLabel").Text, Does.Contain("redundant"));
            }
        }

        [Test]
        public void AnEditedEntryMustNotRepeatAnotherOne()
        {
            var entries = new[] { @"C:\Tools\", "chrome.exe", @"C:\Games\**", null };

            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 1, "C:/tools/"), Is.True, "separators and case");
            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 1, @"C:\Games\**\**"), Is.True, "repeated **");
            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 3, "CHROME.EXE"), Is.True, "null entry replaced");
            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 1, "Chrome.exe"), Is.False, "its own case");
            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 0, "C:/Tools/"), Is.False, "its own separators");
            Assert.That(InputDialog.RepeatsAnotherEntry(entries, 1, "firefox.exe"), Is.False);

            // The configuration file can already hold a repeated entry; opening it and choosing
            // OK without a change is not an error.
            Assert.That(InputDialog.RepeatsAnotherEntry(new[] { "a.exe", "A.exe" }, 1, "A.exe"), Is.False);
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void ARefusedDuplicateKeepsTheEditDialogOpenWithTheTypedText()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "chrome.exe", "firefox.exe" };
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var list = Find<ListBox>(editor, "applicationsListBox");
                list.SelectedIndex = 0;

                var refused = EditWithF2(list, "FIREFOX.exe", "opera.exe");

                Assert.That(refused, Is.EqualTo(new[] { "FIREFOX.exe" }));
                Assert.That(editor.BuildCandidate().AppNames, Is.EqualTo(new[] { "opera.exe", "firefox.exe" }));
                Assert.That(list.SelectedIndices.Cast<int>(), Is.EqualTo(new[] { 0 }));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void AChangeOfCaseAloneIsShownInTheApplicationList()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "Chrome.exe" };
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var list = Find<ListBox>(editor, "applicationsListBox");
                Assert.That(list.Handle, Is.Not.EqualTo(System.IntPtr.Zero));
                list.SelectedIndex = 0;

                Assert.That(EditWithF2(list, "chrome.exe"), Is.Empty);

                Assert.That(editor.BuildCandidate().AppNames, Is.EqualTo(new[] { "chrome.exe" }));
                // The text the native list box draws, not the item WinForms keeps beside it.
                var shown = new StringBuilder(64);
                SendMessage(list.Handle, LbGetText, System.IntPtr.Zero, shown);
                Assert.That(shown.ToString(), Is.EqualTo("chrome.exe"));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void F2EditsNothingWhileSeveralApplicationsAreSelected()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "chrome.exe", "firefox.exe" };
            using (var editor = new ProxyRuleEditorForm(rule, 0, null, false))
            {
                var list = Find<ListBox>(editor, "applicationsListBox");
                list.SetSelected(0, true);
                list.SetSelected(1, true);

                Assert.That(EditWithF2(list, "opera.exe"), Is.Null, "no dialog");
                Assert.That(editor.BuildCandidate().AppNames, Is.EqualTo(new[] { "chrome.exe", "firefox.exe" }));
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void AnExclusionIsEditedInPlaceAndMustNotRepeatAnotherOne()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { @"C:\Tools\", "vpn.exe" };
            var workspace = new ConfigurationWorkspace();
            typeof(ConfigurationWorkspace)
                .GetProperty("Configuration", BindingFlags.Public | BindingFlags.Instance)
                .SetValue(workspace, configuration);

            using (var form = new MainForm(new UiSettingsStore(), new EngineLocator(),
                new ProxiFyreServiceController(), workspace, new LogTailer(), new DiagnosticsBuilder()))
            {
                var list = (ListBox)typeof(MainForm)
                    .GetField("exclusionsListBox", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(form);
                typeof(MainForm).GetMethod("RefreshExclusionsList", BindingFlags.NonPublic | BindingFlags.Instance)
                    .Invoke(form, new object[] { 1 });

                var refused = EditWithF2(list, "c:/tools/", "VPN.exe");

                Assert.That(refused, Is.EqualTo(new[] { "c:/tools/" }));
                Assert.That(configuration.Excludes, Is.EqualTo(new[] { @"C:\Tools\", "VPN.exe" }));
                Assert.That(list.Items.Cast<string>(), Is.EqualTo(new[] { @"C:\Tools\", "VPN.exe" }));
                Assert.That(list.SelectedIndex, Is.EqualTo(1));
            }
        }

        private const int LbGetText = 0x0189;

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern System.IntPtr SendMessage(
            System.IntPtr window, int message, System.IntPtr index, StringBuilder text);

        /// <summary>
        /// Presses F2 in the list and, in the dialog that opens, types the values one after
        /// another with OK after each, until one is accepted. Returns the refused values, or null
        /// when no dialog opened.
        /// </summary>
        private static List<string> EditWithF2(ListBox list, params string[] values)
        {
            List<string> refused = null;
            var next = 0;
            // The dialog is modal, so it is driven from its own message loop.
            using (var timer = new System.Windows.Forms.Timer { Interval = 20 })
            {
                timer.Tick += (sender, e) =>
                {
                    var dialog = Application.OpenForms.OfType<InputDialog>().SingleOrDefault();
                    if (dialog == null)
                        return;
                    if (refused == null)
                    {
                        refused = new List<string>();
                        dialog.ShowValueError = error => refused.Add(dialog.Value);
                    }
                    if (next == values.Length)
                    {
                        dialog.DialogResult = DialogResult.Cancel;
                        return;
                    }
                    Find<DarkTextBox>(dialog, "valueTextBox").Text = values[next++];
                    Find<Button>(dialog, "okButton").PerformClick();
                };
                timer.Start();
                typeof(Control).GetMethod("OnKeyDown", BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(list, new object[] { new KeyEventArgs(Keys.F2) });
            }
            return refused;
        }

        /// Makes the edited rule ["", "node"]; adding the entry the way the buttons do revalidates.
        private static void SetCatchAllWithNode(ProxyRuleEditorForm editor)
        {
            Find<CheckBox>(editor, "catchAllCheckBox").Checked = true;
            var addApplications = typeof(ProxyRuleEditorForm).GetMethod("AddApplications",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.That(addApplications, Is.Not.Null);
            addApplications.Invoke(editor, new object[] { new[] { "node" } });
        }

        private static T Find<T>(Form form, string name) where T : Control
        {
            var matches = form.Controls.Find(name, true);
            Assert.That(matches.Length, Is.EqualTo(1), name);
            return (T)matches[0];
        }
    }
}
