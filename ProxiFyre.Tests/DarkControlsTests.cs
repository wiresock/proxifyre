using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace ProxiFyre.Tests
{
    [TestFixture]
    [Apartment(ApartmentState.STA)]
    public sealed class DarkControlsTests
    {
        [Test]
        public void TextBoxStaysSingleLineSoPasswordMaskingWorks()
        {
            using (var textBox = new DarkTextBox())
            {
                // A multiline edit control ignores the password character and would show a
                // password in clear text.
                Assert.That(textBox.InnerTextBox.Multiline, Is.False);

                textBox.UseSystemPasswordChar = true;
                Assert.That(textBox.InnerTextBox.UseSystemPasswordChar, Is.True);
            }
        }

        [Test]
        public void TextBoxIsReachableWithTab()
        {
            using (var textBox = new DarkTextBox())
            {
                // The wrapping panel is not selectable, so the inner box must be the tab stop.
                Assert.That(textBox.InnerTextBox.TabStop, Is.True);
            }
        }

        [Test]
        public void LightThemeLeavesTheStockAppearanceInPlace()
        {
            using (var form = new Form())
            using (var button = new Button { UseVisualStyleBackColor = true })
            using (var checkBox = new CheckBox { UseVisualStyleBackColor = true })
            using (var tabControl = new TabControl())
            using (var tabPage = new TabPage { UseVisualStyleBackColor = true })
            using (var statusStrip = new StatusStrip())
            using (var numeric = new NumericUpDown())
            {
                tabControl.TabPages.Add(tabPage);
                form.Controls.AddRange(new Control[] { button, checkBox, tabControl, statusStrip, numeric });

                UiTheme.Light.ApplyTo(form);

                // Assigning BackColor turns UseVisualStyleBackColor off, so the theme must
                // turn it back on last; otherwise buttons and tab pages lose their themed
                // surface in light mode.
                Assert.That(button.UseVisualStyleBackColor, Is.True);
                Assert.That(checkBox.UseVisualStyleBackColor, Is.True);
                Assert.That(tabPage.UseVisualStyleBackColor, Is.True);
                // A status strip is system-rendered by default.
                Assert.That(statusStrip.RenderMode, Is.EqualTo(ToolStripRenderMode.System));
                Assert.That(numeric.BorderStyle, Is.EqualTo(BorderStyle.Fixed3D));
            }
        }

        [Test]
        public void DarkThemeKeepsTheNumericBorderItsOutlineIsPaintedIn()
        {
            using (var form = new Form())
            using (var numeric = new DarkNumericUpDown())
            {
                form.Controls.Add(numeric);

                UiTheme.Dark.ApplyTo(form);

                // Without a border style the inner edit and spin buttons cover the whole
                // control and clip the themed outline away.
                Assert.That(numeric.BorderStyle, Is.Not.EqualTo(BorderStyle.None));
            }
        }

        [Test]
        public void MessageBoxChoiceButtonsAnswerToTheirInitialLetter()
        {
            using (var form = new DarkMessageBoxForm(
                "Continue?", "Prompt", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1))
            {
                var texts = form.Controls.OfType<Button>().OrderBy(b => b.TabIndex).Select(b => b.Text).ToArray();
                Assert.That(texts, Is.EqualTo(new[] { "&Yes", "&No", "Cancel" }));
            }
        }

        [TestCase(MessageBoxButtons.OK, MessageBoxDefaultButton.Button1, DialogResult.OK)]
        [TestCase(MessageBoxButtons.OKCancel, MessageBoxDefaultButton.Button2, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button1, DialogResult.Yes)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2, DialogResult.No)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button3, DialogResult.Yes)]
        [TestCase(MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button3, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.AbortRetryIgnore, MessageBoxDefaultButton.Button2, DialogResult.Retry)]
        public void MessageBoxDefaultFollowsTheRequestedButton(
            MessageBoxButtons buttons, MessageBoxDefaultButton defaultButton, DialogResult expected)
        {
            Assert.That(DarkMessageBoxForm.GetDefaultResult(buttons, defaultButton), Is.EqualTo(expected));
        }

        [TestCase(MessageBoxButtons.OK, DialogResult.OK)]
        [TestCase(MessageBoxButtons.OKCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNoCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.RetryCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNo, DialogResult.None)]
        [TestCase(MessageBoxButtons.AbortRetryIgnore, DialogResult.None)]
        public void MessageBoxEscapeNeverChoosesAnAffirmativeAnswer(
            MessageBoxButtons buttons, DialogResult expected)
        {
            Assert.That(DarkMessageBoxForm.GetCancelResult(buttons), Is.EqualTo(expected));
        }

        [Test]
        public void ConfirmationDefaultingToNoFocusesNoAndIgnoresEscape()
        {
            using (var form = new DarkMessageBoxForm(
                "Remove the selected proxy rule?", "Remove proxy rule",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2))
            {
                var no = form.Controls.OfType<Button>().Single(b => b.DialogResult == DialogResult.No);

                // The focused button answers Enter and Space, so the default must have focus,
                // not merely be the AcceptButton.
                Assert.That(form.ActiveControl, Is.SameAs(no));
                Assert.That(form.AcceptButton, Is.SameAs(no));
                // Esc and the close box must not answer a Yes/No prompt.
                Assert.That(form.CancelButton, Is.Null);
                Assert.That(form.ControlBox, Is.False);
            }
        }

        [Test]
        public void MessageBoxTextLabelIsAtLeastAsWideAsItsTextWasMeasured()
        {
            // Short enough to fit on one line with any message box font.
            const string text = "Remove the selected exclusion?";
            using (var form = new DarkMessageBoxForm(
                text, "Remove exclusion", MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1))
            {
                var label = form.Controls.OfType<Label>().Single();
                var measured = TextRenderer.MeasureText(text, form.Font,
                    new System.Drawing.Size(int.MaxValue, int.MaxValue),
                    TextFormatFlags.Left | TextFormatFlags.NoPrefix);

                // A narrower label would wrap the last word onto a line that is clipped.
                Assert.That(label.Width, Is.GreaterThanOrEqualTo(measured.Width));
                Assert.That(label.Height, Is.GreaterThanOrEqualTo(measured.Height));
                Assert.That(label.Right, Is.LessThanOrEqualTo(form.ClientSize.Width));
            }
        }
    }
}
