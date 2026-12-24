using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System;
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
        public void MaskedTextIsNotExposedAsTheAccessibleNameOfTheWrappingPanel()
        {
            using (var textBox = new DarkTextBox())
            {
                textBox.UseSystemPasswordChar = true;
                textBox.Text = "hunter2";
                textBox.CreateControl();

                // The panel's Text is the inner box's content; it must not become the name
                // screen readers and UI Automation clients are given for the panel.
                Assert.That(textBox.AccessibilityObject.Name, Is.Not.EqualTo("hunter2"));
            }
        }

        [Test]
        public void MessageBoxExposesItsMessageToAssistiveTechnology()
        {
            using (var form = new DarkMessageBoxForm(
                "Uninstall the ProxiFyre Windows service?", "Uninstall service",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2))
            {
                Assert.That(form.AccessibleRole, Is.EqualTo(AccessibleRole.Dialog));
                Assert.That(form.AccessibleDescription, Is.EqualTo("Uninstall the ProxiFyre Windows service?"));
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
        public void TextBoxIsAStockTextBoxInLightModeAndBorderlessInDarkMode()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Light;
                using (var textBox = new DarkTextBox())
                {
                    // The inner box draws its own system border and fills the panel.
                    Assert.That(textBox.InnerTextBox.BorderStyle, Is.EqualTo(BorderStyle.Fixed3D));
                    Assert.That(textBox.Padding, Is.EqualTo(Padding.Empty));
                }

                UiTheme.Current = UiTheme.Dark;
                using (var textBox = new DarkTextBox())
                {
                    // The panel draws the border around a borderless, inset inner box.
                    Assert.That(textBox.InnerTextBox.BorderStyle, Is.EqualTo(BorderStyle.None));
                    Assert.That(textBox.Padding, Is.Not.EqualTo(Padding.Empty));
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void DarkThemeLetsLabelsAndCheckBoxesTakeTheirContainersColor()
        {
            using (var form = new Form())
            using (var tabControl = new TabControl())
            using (var tabPage = new TabPage())
            using (var toolbar = new FlowLayoutPanel())
            using (var label = new Label())
            using (var checkBox = new CheckBox())
            using (var toolbarLabel = new Label())
            {
                toolbar.Controls.Add(toolbarLabel);
                tabPage.Controls.AddRange(new Control[] { label, checkBox, toolbar });
                tabControl.TabPages.Add(tabPage);
                form.Controls.Add(tabControl);

                UiTheme.Dark.ApplyTo(form);

                // A fixed background color would show as a darker box on the page.
                Assert.That(tabPage.BackColor, Is.EqualTo(UiTheme.Dark.Surface));
                Assert.That(label.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(checkBox.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(toolbar.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(toolbarLabel.BackColor, Is.EqualTo(tabPage.BackColor));
            }
        }

        [Test]
        public void ThemesKeepTheStockGridHeaderStyleApartFromItsColors()
        {
            using (var stock = new DataGridView())
            {
                foreach (var theme in new[] { UiTheme.Light, UiTheme.Dark })
                {
                    using (var form = new Form())
                    using (var grid = new DataGridView())
                    {
                        form.Controls.Add(grid);

                        theme.ApplyTo(form);

                        // Header text wraps by default; a bare replacement style loses that.
                        Assert.That(grid.ColumnHeadersDefaultCellStyle.WrapMode,
                            Is.EqualTo(stock.ColumnHeadersDefaultCellStyle.WrapMode));
                        Assert.That(grid.ColumnHeadersDefaultCellStyle.Alignment,
                            Is.EqualTo(stock.ColumnHeadersDefaultCellStyle.Alignment));
                    }
                }
            }
        }

        [Test]
        public void DarkThemeGivesAThemedListBoxAFrame()
        {
            using (var form = new Form())
            using (var listBox = new DarkListBox())
            {
                form.Controls.Add(listBox);

                UiTheme.Dark.ApplyTo(form);

                // Without a frame the list is invisible on a page of the same color.
                Assert.That(listBox.BorderStyle, Is.EqualTo(BorderStyle.FixedSingle));
            }
        }

        [Test]
        public void MessageTooLongForTheScreenScrollsAndKeepsItsButtonsReachable()
        {
            var text = string.Join(Environment.NewLine,
                Enumerable.Repeat("The service reported an error while starting; see the log for details.", 400));
            using (var form = new DarkMessageBoxForm(
                text, "ProxiFyre service", MessageBoxButtons.YesNo, MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button2))
            {
                var workingArea = Screen.PrimaryScreen.WorkingArea;

                Assert.That(form.ClientSize.Height, Is.LessThan(workingArea.Height));
                Assert.That(form.ClientSize.Width, Is.LessThan(workingArea.Width));
                foreach (var button in form.Controls.OfType<Button>())
                    Assert.That(form.ClientRectangle.Contains(button.Bounds), Is.True);

                // The text is in a scrolling area, and is taller than that area.
                var scrollArea = form.Controls.OfType<Panel>().Single();
                Assert.That(scrollArea.AutoScroll, Is.True);
                Assert.That(form.ClientRectangle.Contains(scrollArea.Bounds), Is.True);
                Assert.That(scrollArea.Controls.OfType<Label>().Single().Height,
                    Is.GreaterThan(scrollArea.Height));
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
