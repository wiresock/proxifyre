using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System;
using System.Collections.Generic;
using System.Linq;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class ServiceStartTypeTests
    {
        [TestCase(2u, false, ProxiFyreServiceStartType.Automatic)]
        [TestCase(2u, true, ProxiFyreServiceStartType.AutomaticDelayed)]
        [TestCase(3u, false, ProxiFyreServiceStartType.Manual)]
        [TestCase(3u, true, ProxiFyreServiceStartType.Manual)]
        [TestCase(4u, false, ProxiFyreServiceStartType.Disabled)]
        [TestCase(4u, true, ProxiFyreServiceStartType.Disabled)]
        [TestCase(0u, false, ProxiFyreServiceStartType.Other)]
        [TestCase(1u, false, ProxiFyreServiceStartType.Other)]
        [TestCase(5u, false, ProxiFyreServiceStartType.Unknown)]
        [TestCase(0xFFFFFFFFu, false, ProxiFyreServiceStartType.Unknown)]
        public void NativeStartTypeMapsToDisplayedStartType(uint nativeStartType, bool delayed,
            ProxiFyreServiceStartType expected)
        {
            Assert.That(ServiceStartTypeMapper.FromNative(nativeStartType, delayed),
                Is.EqualTo(expected));
        }

        [TestCase(ProxiFyreServiceStartType.Manual, 3u, false)]
        [TestCase(ProxiFyreServiceStartType.Automatic, 2u, false)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, 2u, true)]
        public void SelectableStartTypesMapToNativeValuesAndRoundTrip(
            ProxiFyreServiceStartType startType, uint expectedNative, bool expectedDelayed)
        {
            uint native;
            bool delayed;
            ServiceStartTypeMapper.ToNative(startType, out native, out delayed);

            Assert.Multiple(() =>
            {
                Assert.That(native, Is.EqualTo(expectedNative));
                Assert.That(delayed, Is.EqualTo(expectedDelayed));
                Assert.That(ServiceStartTypeMapper.FromNative(native, delayed), Is.EqualTo(startType));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Disabled)]
        [TestCase(ProxiFyreServiceStartType.Other)]
        [TestCase(ProxiFyreServiceStartType.Unknown)]
        public void UnsupportedStartTypesAreNeverMappedForWriting(ProxiFyreServiceStartType startType)
        {
            uint native;
            bool delayed;
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                ServiceStartTypeMapper.ToNative(startType, out native, out delayed));
        }

        [TestCase(ProxiFyreServiceStartType.Manual, "Manual")]
        [TestCase(ProxiFyreServiceStartType.Automatic, "Automatic")]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, "Automatic (Delayed Start)")]
        [TestCase(ProxiFyreServiceStartType.Disabled, "Disabled")]
        [TestCase(ProxiFyreServiceStartType.Unknown, "Unknown")]
        public void StartTypesUseServicesConsoleNames(ProxiFyreServiceStartType startType,
            string expected)
        {
            Assert.That(ServiceStartTypeMapper.ToDisplayString(startType), Is.EqualTo(expected));
        }

        [TestCase(ProxiFyreServiceStartType.Manual, true, false, false)]
        [TestCase(ProxiFyreServiceStartType.Automatic, true, true, false)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, true, true, false)]
        [TestCase(ProxiFyreServiceStartType.Disabled, false, false, true)]
        [TestCase(ProxiFyreServiceStartType.Other, false, false, true)]
        [TestCase(ProxiFyreServiceStartType.Unknown, false, false, false)]
        public void PolicyOffersOnlyManualAndAutomaticAndGatesAutomaticStart(
            ProxiFyreServiceStartType startType, bool selectable, bool requiresVerifiedEngine,
            bool requiresConfirmation)
        {
            Assert.Multiple(() =>
            {
                Assert.That(ServiceStartTypePolicy.IsSelectable(startType), Is.EqualTo(selectable));
                Assert.That(ServiceStartTypePolicy.RequiresVerifiedEngine(startType),
                    Is.EqualTo(requiresVerifiedEngine));
                Assert.That(ServiceStartTypePolicy.RequiresConfirmationToReplace(startType),
                    Is.EqualTo(requiresConfirmation));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Manual, "start:3", "delayed:False")]
        [TestCase(ProxiFyreServiceStartType.Automatic, "start:2", "delayed:False")]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, "start:2", "delayed:True")]
        public void WriterSetsStartTypeBeforeExplicitDelayedFlag(
            ProxiFyreServiceStartType startType, string firstCall, string secondCall)
        {
            var api = new RecordingStartConfigurationApi();

            ServiceStartTypeWriter.Apply(api, startType);

            Assert.That(api.Calls, Is.EqualTo(new[] { firstCall, secondCall }));
        }

        [TestCase(ProxiFyreServiceStartType.Disabled)]
        [TestCase(ProxiFyreServiceStartType.Other)]
        [TestCase(ProxiFyreServiceStartType.Unknown)]
        public void WriterMakesNoCallForUnsupportedStartTypes(ProxiFyreServiceStartType startType)
        {
            var api = new RecordingStartConfigurationApi();

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                ServiceStartTypeWriter.Apply(api, startType));
            Assert.That(api.Calls, Is.Empty);
        }

        [Test]
        public void WriterDoesNotWriteDelayedFlagWhenStartTypeChangeFails()
        {
            var api = new RecordingStartConfigurationApi { FailStartType = true };

            Assert.Throws<System.ComponentModel.Win32Exception>(() =>
                ServiceStartTypeWriter.Apply(api, ProxiFyreServiceStartType.AutomaticDelayed));
            Assert.That(api.Calls, Is.EqualTo(new[] { "start:2" }));
        }

        [Test]
        public void WriterRequiresApi()
        {
            Assert.Throws<ArgumentNullException>(() =>
                ServiceStartTypeWriter.Apply(null, ProxiFyreServiceStartType.Manual));
        }

        [Test]
        public void StatusDefaultsToUnknownStartType()
        {
            var status = new ServiceStatusInfo(ProxiFyreServiceState.Stopped);

            Assert.That(status.StartType, Is.EqualTo(ProxiFyreServiceStartType.Unknown));
        }

        [TestCase(ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed)]
        public void ChangeIsConfirmedOnlyWhenScmReportsTheRequestedType(
            ProxiFyreServiceStartType requested)
        {
            var confirmed = ServiceStartTypeChangeEvaluator.Evaluate(requested,
                new ServiceStatusInfo(ProxiFyreServiceState.Running, null, requested));
            var other = requested == ProxiFyreServiceStartType.Manual
                ? ProxiFyreServiceStartType.Automatic
                : ProxiFyreServiceStartType.Manual;
            var mismatch = ServiceStartTypeChangeEvaluator.Evaluate(requested,
                new ServiceStatusInfo(ProxiFyreServiceState.Running, null, other));

            Assert.Multiple(() =>
            {
                Assert.That(confirmed.Success, Is.True);
                Assert.That(confirmed.Message, Does.Contain(ServiceStartTypeMapper.ToDisplayString(requested)));
                Assert.That(confirmed.Message, Does.Contain("not started or stopped"));
                Assert.That(confirmed.Status.State, Is.EqualTo(ProxiFyreServiceState.Running));
                Assert.That(mismatch.Success, Is.False);
                Assert.That(mismatch.Message, Does.Contain(ServiceStartTypeMapper.ToDisplayString(other)));
            });
        }

        [Test]
        public void ChangeIsNotConfirmedWithoutFinalStatusOrInstalledService()
        {
            var missing = ServiceStartTypeChangeEvaluator.Evaluate(
                ProxiFyreServiceStartType.Automatic, null);
            var removed = ServiceStartTypeChangeEvaluator.Evaluate(
                ProxiFyreServiceStartType.Automatic,
                new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled));

            Assert.Multiple(() =>
            {
                Assert.That(missing.Success, Is.False);
                Assert.That(missing.Status.State, Is.EqualTo(ProxiFyreServiceState.Error));
                Assert.That(removed.Success, Is.False);
            });
        }

        [TestCase(ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed)]
        public void SelectorShowsSelectableCurrentTypeWithThreeOptions(
            ProxiFyreServiceStartType current)
        {
            var view = ServiceStartTypeSelectionEvaluator.Evaluate(
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null, current));

            Assert.Multiple(() =>
            {
                Assert.That(view.CanChange, Is.True);
                Assert.That(view.Current.IsSelectable, Is.True);
                Assert.That(view.Current.StartType, Is.EqualTo(current));
                Assert.That(view.Options.Select(option => option.StartType), Is.EqualTo(new[]
                {
                    ProxiFyreServiceStartType.Manual,
                    ProxiFyreServiceStartType.Automatic,
                    ProxiFyreServiceStartType.AutomaticDelayed
                }));
                Assert.That(view.Options.All(option => option.IsSelectable), Is.True);
                Assert.That(view.Options, Does.Contain(view.Current));
                Assert.That(view.Note, Is.EqualTo(ServiceStartTypeSelectionEvaluator.DefaultNote));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Disabled, "Disabled (set outside ProxiFyre)")]
        [TestCase(ProxiFyreServiceStartType.Other, "Other (set outside ProxiFyre)")]
        public void SelectorShowsOutsideStartTypeAsDisplayOnlyEntry(
            ProxiFyreServiceStartType current, string expectedText)
        {
            var status = new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null, current);
            var view = ServiceStartTypeSelectionEvaluator.Evaluate(status);

            Assert.Multiple(() =>
            {
                Assert.That(view.CanChange, Is.True);
                Assert.That(view.Current.IsSelectable, Is.False);
                Assert.That(view.Current.Text, Is.EqualTo(expectedText));
                Assert.That(view.Options.First(), Is.EqualTo(view.Current));
                Assert.That(view.Options.Skip(1).All(option => option.IsSelectable), Is.True);
                Assert.That(view.Options.Count(option => option.IsSelectable), Is.EqualTo(3));
                Assert.That(view.Options.Any(option => option.IsSelectable &&
                                                       option.StartType == ProxiFyreServiceStartType.Disabled),
                    Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status, view.Current), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status,
                    ServiceStartTypeOption.Manual), Is.True);
            });
        }

        [TestCase(ProxiFyreServiceState.NotInstalled, ProxiFyreServiceStartType.Unknown, "Not installed")]
        [TestCase(ProxiFyreServiceState.DeletionPending, ProxiFyreServiceStartType.Automatic, "Deletion pending")]
        [TestCase(ProxiFyreServiceState.Error, ProxiFyreServiceStartType.Unknown, "Unknown")]
        [TestCase(ProxiFyreServiceState.Unknown, ProxiFyreServiceStartType.Unknown, "Unknown")]
        [TestCase(ProxiFyreServiceState.Running, ProxiFyreServiceStartType.Unknown, "Unknown")]
        public void SelectorIsDisabledWhenStartTypeCannotBeChanged(ProxiFyreServiceState state,
            ProxiFyreServiceStartType startType, string expectedText)
        {
            var status = new ServiceStatusInfo(state, null, startType);
            var view = ServiceStartTypeSelectionEvaluator.Evaluate(status);

            Assert.Multiple(() =>
            {
                Assert.That(view.CanChange, Is.False);
                Assert.That(view.Current.IsSelectable, Is.False);
                Assert.That(view.Current.Text, Is.EqualTo(expectedText));
                Assert.That(view.Options, Is.EqualTo(new[] { view.Current }));
                Assert.That(view.Note, Is.Not.Empty);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status,
                    ServiceStartTypeOption.Automatic), Is.False);
            });
        }

        [Test]
        public void SelectorTreatsMissingStatusAsUnknown()
        {
            var view = ServiceStartTypeSelectionEvaluator.Evaluate(null);

            Assert.Multiple(() =>
            {
                Assert.That(view.CanChange, Is.False);
                Assert.That(view.Current.Text, Is.EqualTo("Unknown"));
            });
        }

        [Test]
        public void ApplyIsAvailableOnlyForADifferentSelectableType()
        {
            var status = new ServiceStatusInfo(ProxiFyreServiceState.Running, null,
                ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status,
                    ServiceStartTypeOption.Automatic), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status,
                    ServiceStartTypeOption.AutomaticDelayed), Is.True);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status,
                    ServiceStartTypeOption.Manual), Is.True);
                Assert.That(ServiceStartTypeSelectionEvaluator.CanApply(status, null), Is.False);
            });
        }

        [Test]
        public void OptionsCompareByValueSoRefreshesKeepTheSelection()
        {
            var first = new ServiceStartTypeOption(ProxiFyreServiceStartType.Disabled,
                "Disabled (set outside ProxiFyre)", false);
            var second = new ServiceStartTypeOption(ProxiFyreServiceStartType.Disabled,
                "Disabled (set outside ProxiFyre)", false);

            Assert.Multiple(() =>
            {
                Assert.That(first, Is.EqualTo(second));
                Assert.That(first.GetHashCode(), Is.EqualTo(second.GetHashCode()));
                Assert.That(first, Is.Not.EqualTo(ServiceStartTypeOption.Manual));
                Assert.That(ServiceStartTypeOption.AutomaticDelayed.ToString(),
                    Is.EqualTo("Automatic (Delayed Start)"));
                Assert.That(ServiceStartTypeOption.ForSelectable(ProxiFyreServiceStartType.Disabled),
                    Is.Null);
            });
        }

        [Test]
        public void DisabledCannotBeASelectableOption()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new ServiceStartTypeOption(ProxiFyreServiceStartType.Disabled, "Disabled", true));
        }

        [Test]
        public void SelectorOptionListCannotBeModifiedByCallers()
        {
            var view = ServiceStartTypeSelectionEvaluator.Evaluate(new ServiceStatusInfo(
                ProxiFyreServiceState.Stopped, null, ProxiFyreServiceStartType.Manual));
            var list = view.Options as IList<ServiceStartTypeOption>;

            Assert.That(list == null || list.IsReadOnly, Is.True);
        }

        [Test]
        public void ControllerRejectsUnsupportedOrUnverifiedStartTypeRequests()
        {
            using (var controller = new ProxiFyreServiceController())
            {
                Assert.Throws<ArgumentOutOfRangeException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.Disabled, null, null,
                        TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
                Assert.Throws<ArgumentException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.Automatic, null,
                        () => true, TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
                Assert.Throws<ArgumentNullException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.AutomaticDelayed,
                        @"C:\Program Files\ProxiFyre\ProxiFyre.exe", null,
                        TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
            }
        }

        [Test]
        public void DiagnosticsIncludeStartTypeOnlyForAnInstalledService()
        {
            var diagnostics = new DiagnosticsBuilder();
            var installed = diagnostics.Build(new DiagnosticsContext
            {
                ServiceStatus = new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null,
                    ProxiFyreServiceStartType.AutomaticDelayed)
            });
            var missing = diagnostics.Build(new DiagnosticsContext
            {
                ServiceStatus = new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled)
            });

            Assert.Multiple(() =>
            {
                Assert.That(installed, Does.Contain("Service startup type: Automatic (Delayed Start)"));
                Assert.That(missing, Does.Not.Contain("Service startup type:"));
            });
        }

        private sealed class RecordingStartConfigurationApi : IServiceStartConfigurationApi
        {
            public List<string> Calls { get; } = new List<string>();
            public bool FailStartType { get; set; }

            public void ChangeStartType(uint nativeStartType)
            {
                Calls.Add("start:" + nativeStartType);
                if (FailStartType)
                    throw new System.ComponentModel.Win32Exception(5);
            }

            public void ChangeDelayedAutoStart(bool delayedAutoStart)
            {
                Calls.Add("delayed:" + delayedAutoStart);
            }
        }
    }
}
