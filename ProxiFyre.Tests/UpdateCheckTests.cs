using NUnit.Framework;
using ProxiFyreUI.Forms;
using ProxiFyreUI.Infrastructure;
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class UpdateCheckTests
    {
        private static readonly DateTime Now = new DateTime(2026, 12, 25, 12, 0, 0, DateTimeKind.Utc);

        [TestCase("v2.13.0", "2.13.0")]
        [TestCase("v10.0.123456789", "10.0.123456789")]
        public void ReleaseTagsAreParsed(string tag, string expected)
        {
            Version version;
            Assert.That(ReleaseVersion.TryParseTag(tag, out version), Is.True);
            Assert.That(ReleaseVersion.Format(version), Is.EqualTo(expected));
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("v")]
        [TestCase("2.13.0")]
        [TestCase("V2.13.0")]
        [TestCase("v2.13")]
        [TestCase("v2.13.0.1")]
        [TestCase("v2.13.0-beta")]
        [TestCase("v2.013.0")]
        [TestCase("v2.13.0\n")]
        [TestCase(" v2.13.0")]
        [TestCase("v2.13.-1")]
        [TestCase("v2.13.9999999999")]
        [TestCase("v2.13.\u0660")]
        [TestCase("v2.13.0/../../../../evil/repo")]
        public void AnythingButAReleaseTagIsRefused(string tag)
        {
            Version version;
            Assert.That(ReleaseVersion.TryParseTag(tag, out version), Is.False);
            Assert.That(version, Is.Null);
        }

        [Test]
        public void ReleasePageAddressIsBuiltFromTheVersion()
        {
            Assert.That(ReleaseVersion.GetReleasePageUrl(new Version(2, 13, 0, 0)),
                Is.EqualTo("https://github.com/wiresock/proxifyre/releases/tag/v2.13.0"));
        }

        [TestCase("file:///C:/Windows/System32/cmd.exe")]
        [TestCase("http://github.com/wiresock/proxifyre")]
        [TestCase(@"C:\Windows\System32\cmd.exe")]
        [TestCase("")]
        public void OnlyHttpsAddressesAreOpened(string address)
        {
            Assert.That(() => DesktopShellLauncher.OpenWebPage(address), Throws.ArgumentException);
        }

        [Test]
        public void AutomaticCheckIsDueOnceADay()
        {
            Assert.Multiple(() =>
            {
                Assert.That(IsDue(null), Is.True, "never checked");
                Assert.That(IsDue(Now), Is.False);
                Assert.That(IsDue(Now.AddHours(-24).AddSeconds(1)), Is.False);
                Assert.That(IsDue(Now.AddHours(-24)), Is.True);
                Assert.That(IsDue(Now.AddMinutes(1)), Is.True, "the clock was moved back");
                Assert.That(UpdateCheckPolicy.IsAutomaticCheckDue(
                    new UiSettings { CheckForUpdates = false }, Now), Is.False, "turned off");
            });
        }

        [TestCase("2.12.0", false)]
        [TestCase("2.11.9", false)]
        [TestCase("2.12.1", true)]
        [TestCase("2.100.0", true)]
        [TestCase("not a version", false)]
        [TestCase(null, false)]
        public void OnlyANewerReleaseIsAvailable(string latest, bool available)
        {
            // Assembly versions have four parts, releases three.
            var policy = new UpdateCheckPolicy(new Version(2, 12, 0, 0));
            var settings = new UiSettings { LatestReleaseVersion = latest };

            Assert.That(policy.GetAvailableVersion(settings) != null, Is.EqualTo(available));
            Assert.That(policy.ShouldNotify(settings), Is.EqualTo(available));
        }

        [Test]
        public void NotificationIsShownOncePerReleaseAndNotForASkippedOne()
        {
            var policy = new UpdateCheckPolicy(new Version(2, 12, 0));
            var settings = new UiSettings { LatestReleaseVersion = "2.13.0" };
            Assert.That(policy.ShouldNotify(settings), Is.True);

            settings.NotifiedReleaseVersion = "2.13.0";
            Assert.That(policy.ShouldNotify(settings), Is.False, "already shown");

            settings.LatestReleaseVersion = "2.14.0";
            Assert.That(policy.ShouldNotify(settings), Is.True, "a newer release");

            settings.SkippedReleaseVersion = "2.14.0";
            Assert.That(policy.ShouldNotify(settings), Is.False, "skipped");
            Assert.That(policy.IsAvailableVersionSkipped(settings), Is.True);
            Assert.That(policy.Describe(settings), Does.Contain("2.14.0").And.Contain("skip"));

            settings.LatestReleaseVersion = "2.14.1";
            Assert.That(policy.IsAvailableVersionSkipped(settings), Is.False);
            Assert.That(policy.ShouldNotify(settings), Is.True, "newer than the skipped one");

            settings.NotifiedReleaseVersion = "2.15.0";
            Assert.That(policy.ShouldNotify(settings), Is.False, "2.15.0 was withdrawn");

            settings.NotifiedReleaseVersion = null;
            settings.CheckForUpdates = false;
            Assert.That(policy.ShouldNotify(settings), Is.False, "turned off during a check");
        }

        [Test]
        public void FailedAutomaticCheckIsNotedNextToTheLastResult()
        {
            var policy = new UpdateCheckPolicy(new Version(2, 12, 0));
            var settings = new UiSettings();
            Assert.That(policy.Describe(settings, true),
                Does.StartWith("The last automatic check").And.Not.Contain("Not checked yet"));

            settings.LastUpdateCheckUtc = Now;
            Assert.That(policy.Describe(settings, true),
                Does.StartWith("No newer version.").And.Contain("The last automatic check"));

            settings.LatestReleaseVersion = "2.13.0";
            Assert.That(policy.Describe(settings, true),
                Does.StartWith("Version 2.13.0 is available.").And.Contain("The last automatic check"));

            settings.CheckForUpdates = false;
            Assert.That(policy.Describe(settings, true), Is.EqualTo(policy.Describe(settings)),
                "nothing is repeated when the daily check is off");
        }

        [Test]
        public void VersionIsTakenFromTheTagName()
        {
            Assert.That(GitHubReleaseSource.ParseLatestVersion(
                    "{\"html_url\":\"https://example.com/\",\"tag_name\":\"v2.13.0\"," +
                    "\"draft\":false,\"prerelease\":false,\"assets\":[{\"name\":\"a\"}]}"),
                Is.EqualTo(new Version(2, 13, 0)));
        }

        [TestCase("")]
        [TestCase("<html></html>")]
        [TestCase("[]")]
        [TestCase("null")]
        [TestCase("{}")]
        [TestCase("{\"tag_name\":5}")]
        [TestCase("{\"tag_name\":\"nightly\"}")]
        [TestCase("{\"tag_name\":\"v2.13.0\",\"draft\":true}")]
        [TestCase("{\"tag_name\":\"v2.13.0\",\"prerelease\":true}")]
        public void UnusableAnswerIsAnUpdateCheckFailure(string json)
        {
            Assert.That(() => GitHubReleaseSource.ParseLatestVersion(json),
                Throws.TypeOf<UpdateCheckException>());
        }

        [Test]
        public void RequestIsAnonymousAndUsesTls12WithoutRedirects()
        {
            using (var handler = GitHubReleaseSource.CreateHandler())
            {
                Assert.That(handler.SslProtocols, Is.EqualTo(SslProtocols.Tls12));
                Assert.That(handler.AllowAutoRedirect, Is.False);
                Assert.That(handler.UseCookies, Is.False);
                Assert.That(handler.UseDefaultCredentials, Is.False);
            }

            HttpRequestMessage sent = null;
            var version = Check((request, token) =>
            {
                sent = request;
                return Answer(HttpStatusCode.OK, "{\"tag_name\":\"v2.13.0\"}");
            });

            Assert.That(version, Is.EqualTo(new Version(2, 13, 0)));
            Assert.That(sent.Method, Is.EqualTo(HttpMethod.Get));
            Assert.That(sent.RequestUri.AbsoluteUri, Is.EqualTo(
                "https://api.github.com/repos/wiresock/proxifyre/releases/latest"));
            Assert.That(sent.Headers.UserAgent.ToString(), Is.EqualTo("ProxiFyreUI"));
            Assert.That(sent.Headers.Authorization, Is.Null);
            // A pinned version stops working when GitHub retires it.
            Assert.That(sent.Headers.Contains("X-GitHub-Api-Version"), Is.False);
        }

        [TestCase(HttpStatusCode.Forbidden, "Try again later")]
        [TestCase((HttpStatusCode)429, "Try again later")]
        [TestCase(HttpStatusCode.NotFound, "404")]
        [TestCase(HttpStatusCode.MovedPermanently, "301")]
        public void HttpFailureIsExplained(HttpStatusCode status, string expected)
        {
            Assert.That(() => Check((request, token) => Answer(status, "{\"tag_name\":\"v9.0.0\"}")),
                Throws.TypeOf<UpdateCheckException>().With.Message.Contains(expected));
        }

        [Test]
        public void NetworkFailureIsExplained()
        {
            Assert.That(() => Check((request, token) => throw new HttpRequestException("outer",
                    new WebException("The remote name could not be resolved"))),
                Throws.TypeOf<UpdateCheckException>().With.Message
                    .Contains("The remote name could not be resolved"));
        }

        [Test]
        public void OversizedAnswerIsRefused()
        {
            Assert.That(() => Check((request, token) => Answer(HttpStatusCode.OK,
                    "{\"tag_name\":\"v2.13.0\",\"body\":\"" +
                    new string('x', GitHubReleaseSource.MaximumResponseBytes) + "\"}")),
                Throws.TypeOf<UpdateCheckException>());
        }

        [Test]
        public void TimeoutIsAFailureButCancellationIsNot()
        {
            Assert.That(() => Check(async (request, token) =>
                {
                    await Task.Delay(Timeout.Infinite, token);
                    return null;
                }, TimeSpan.FromMilliseconds(50)),
                Throws.TypeOf<UpdateCheckException>().With.Message.Contains("in time"));

            using (var cancellation = new CancellationTokenSource())
            using (var source = new GitHubReleaseSource(new StubHandler((request, token) =>
                {
                    cancellation.Cancel();
                    token.ThrowIfCancellationRequested();
                    return null;
                }), TimeSpan.FromSeconds(30)))
            {
                Assert.That(() => source.GetLatestVersionAsync(cancellation.Token).GetAwaiter()
                    .GetResult(), Throws.InstanceOf<OperationCanceledException>());
            }
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void MainWindowShowsSkipsAndRestoresAnAvailableRelease()
        {
            WithMainForm(new StubReleaseSource(() => new Version(999, 0, 0)), (form, store) =>
            {
                var status = Field<Label>(form, "updateStatusLabel");
                var open = Field<Button>(form, "openReleasePageButton");
                var skip = Field<Button>(form, "skipUpdateButton");
                Assert.That(status.Text, Is.EqualTo("Not checked yet."));
                Assert.That(open.Enabled || skip.Enabled, Is.False);

                CheckForUpdates(form, false);
                Assert.That(status.Text, Does.StartWith("Version 999.0.0 is available."));
                Assert.That(Field<Label>(form, "guiVersionValueLabel").Text,
                    Does.EndWith("(999.0.0 is available)"));
                Assert.That(open.Enabled && skip.Enabled, Is.True);
                var saved = store.Load();
                Assert.That(saved.LastUpdateCheckUtc, Is.Not.Null);
                Assert.That(saved.LatestReleaseVersion, Is.EqualTo("999.0.0"));
                Assert.That(saved.NotifiedReleaseVersion, Is.EqualTo("999.0.0"));

                Invoke(form, "SkipUpdateButton_Click", null, EventArgs.Empty);
                Assert.That(skip.Enabled, Is.False);
                Assert.That(open.Enabled, Is.True);
                Assert.That(status.Text, Does.Contain("skip"));
                Assert.That(store.Load().SkippedReleaseVersion, Is.EqualTo("999.0.0"));

                CheckForUpdates(form, false);
                Assert.That(skip.Enabled, Is.False, "an automatic check keeps the choice");
                CheckForUpdates(form, true);
                Assert.That(skip.Enabled, Is.True, "Check now brings the version back");
                Assert.That(store.Load().SkippedReleaseVersion, Is.Null);
            });
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void AutomaticFailureIsNotedAndARequestedOneIsExplained()
        {
            var offline = true;
            WithMainForm(new StubReleaseSource(() => offline
                    ? throw new UpdateCheckException("No network.")
                    : new Version(1, 0, 0)),
                (form, store) =>
                {
                    var status = Field<Label>(form, "updateStatusLabel");
                    var normalColor = status.ForeColor;
                    CheckForUpdates(form, false);
                    Assert.That(status.Text, Does.StartWith("The last automatic check"));
                    Assert.That(status.Text, Does.Not.Contain("No network."));
                    Assert.That(status.ForeColor, Is.EqualTo(normalColor), "a note, not an error");

                    CheckForUpdates(form, true);
                    Assert.That(status.Text, Is.EqualTo("No network."));
                    Assert.That(status.ForeColor, Is.Not.EqualTo(normalColor));
                    Assert.That(Field<Button>(form, "checkForUpdatesButton").Enabled, Is.True);
                    Assert.That(store.Load().LastUpdateCheckUtc, Is.Null,
                        "a failed check is due again");

                    CheckForUpdates(form, false);
                    Field<CheckBox>(form, "checkForUpdatesCheckBox").Checked = false;
                    Assert.That(status.Text, Is.EqualTo("Not checked yet."), "no more automatic checks");

                    offline = false;
                    Field<CheckBox>(form, "checkForUpdatesCheckBox").Checked = true;
                    Assert.That(status.Text, Does.StartWith("No newer version."));
                    Assert.That(status.Text, Does.Not.Contain("The last automatic check"));
                });
        }

        [Test]
        [Apartment(ApartmentState.STA)]
        public void ClearingTheCheckBoxStopsAutomaticChecksAndIsSaved()
        {
            var requests = 0;
            WithMainForm(new StubReleaseSource(() =>
            {
                requests++;
                return new Version(1, 0, 0);
            }), (form, store) =>
            {
                var checkBox = Field<CheckBox>(form, "checkForUpdatesCheckBox");
                Assert.That(checkBox.Checked, Is.True);

                checkBox.Checked = false;
                Assert.That(store.Load().CheckForUpdates, Is.False);
                Invoke(form, "CheckForUpdatesIfDueAsync");
                Assert.That(requests, Is.Zero);

                checkBox.Checked = true;
                Assert.That(store.Load().CheckForUpdates, Is.True);
                Assert.That(requests, Is.EqualTo(1), "a due check runs when it is turned on");
            });
        }

        private static bool IsDue(DateTime? lastCheck)
        {
            return UpdateCheckPolicy.IsAutomaticCheckDue(
                new UiSettings { LastUpdateCheckUtc = lastCheck }, Now);
        }

        private static Version Check(
            Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> answer,
            TimeSpan? timeout = null)
        {
            using (var source = new GitHubReleaseSource(new StubHandler(answer),
                timeout ?? TimeSpan.FromSeconds(30)))
                return source.GetLatestVersionAsync(CancellationToken.None).GetAwaiter().GetResult();
        }

        private static Task<HttpResponseMessage> Answer(HttpStatusCode status, string body)
        {
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body)
            });
        }

        private static void WithMainForm(IReleaseSource source, Action<MainForm, UiSettingsStore> test)
        {
            var directory = Path.Combine(Path.GetTempPath(), "proxifyre-update-check-" +
                Guid.NewGuid().ToString("N"));
            var store = new UiSettingsStore(Path.Combine(directory, "ui-settings.json"));
            try
            {
                using (var form = new MainForm(store, new EngineLocator(),
                    new ProxiFyreServiceController(), new ConfigurationWorkspace(), new LogTailer(),
                    new DiagnosticsBuilder(), source))
                    test(form, store);
            }
            finally
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, true);
            }
        }

        // The stub source completes synchronously, so the whole check does as well.
        private static void CheckForUpdates(MainForm form, bool requestedByUser)
        {
            Invoke(form, "CheckForUpdatesAsync", requestedByUser);
        }

        private static void Invoke(MainForm form, string method, params object[] arguments)
        {
            var result = typeof(MainForm).GetMethod(method,
                BindingFlags.Instance | BindingFlags.NonPublic).Invoke(form, arguments);
            if (result is Task task)
            {
                Assert.That(task.IsCompleted, Is.True);
                task.GetAwaiter().GetResult();
            }
        }

        private static T Field<T>(MainForm form, string name) where T : class
        {
            return (T)typeof(MainForm).GetField(name,
                BindingFlags.Instance | BindingFlags.NonPublic).GetValue(form);
        }

        private sealed class StubReleaseSource : IReleaseSource
        {
            private readonly Func<Version> _answer;

            internal StubReleaseSource(Func<Version> answer)
            {
                _answer = answer;
            }

            public Task<Version> GetLatestVersionAsync(CancellationToken cancellationToken)
            {
                try
                {
                    return Task.FromResult(_answer());
                }
                catch (UpdateCheckException ex)
                {
                    return Task.FromException<Version>(ex);
                }
            }

            public void Dispose()
            {
            }
        }

        private sealed class StubHandler : HttpMessageHandler
        {
            private readonly Func<HttpRequestMessage, CancellationToken,
                Task<HttpResponseMessage>> _answer;

            internal StubHandler(Func<HttpRequestMessage, CancellationToken,
                Task<HttpResponseMessage>> answer)
            {
                _answer = answer;
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
                CancellationToken cancellationToken) => _answer(request, cancellationToken);
        }
    }
}
