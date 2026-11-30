using NUnit.Framework;
using ProxiFyreUI.Forms;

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
    }
}
