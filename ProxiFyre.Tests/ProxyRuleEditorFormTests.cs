using NUnit.Framework;
using ProxiFyreUI.Forms;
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
                Does.Contain("shadow all later enabled rules"));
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

        private static T Find<T>(Form form, string name) where T : Control
        {
            var matches = form.Controls.Find(name, true);
            Assert.That(matches.Length, Is.EqualTo(1), name);
            return (T)matches[0];
        }
    }
}
