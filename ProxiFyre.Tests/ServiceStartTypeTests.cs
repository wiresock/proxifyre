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
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.Disabled,
                        ProxiFyreServiceStartType.Manual, null, null,
                        TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
                Assert.Throws<ArgumentOutOfRangeException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.Manual,
                        ProxiFyreServiceStartType.Unknown, null, null,
                        TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
                Assert.Throws<ArgumentException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.Automatic,
                        ProxiFyreServiceStartType.Manual, null,
                        () => true, TimeSpan.FromSeconds(1), System.Threading.CancellationToken.None));
                Assert.Throws<ArgumentNullException>(() =>
                    controller.SetStartTypeAsync(ProxiFyreServiceStartType.AutomaticDelayed,
                        ProxiFyreServiceStartType.Manual,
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

        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, "delayed:True")]
        [TestCase(ProxiFyreServiceStartType.Automatic, "delayed:False")]
        [TestCase(ProxiFyreServiceStartType.Manual, "delayed:False")]
        public void WriterReportsPartialChangeWhenDelayedFlagFails(
            ProxiFyreServiceStartType startType, string delayedCall)
        {
            var api = new RecordingStartConfigurationApi { FailDelayed = true };

            var exception = Assert.Throws<ServiceStartTypePartialChangeException>(() =>
                ServiceStartTypeWriter.Apply(api, startType));

            Assert.Multiple(() =>
            {
                Assert.That(api.Calls.Count, Is.EqualTo(2));
                Assert.That(api.Calls[1], Is.EqualTo(delayedCall));
                Assert.That(exception.Requested, Is.EqualTo(startType));
                Assert.That(exception.InnerException,
                    Is.InstanceOf<System.ComponentModel.Win32Exception>());
            });
        }

        [Test]
        public void PartialChangeStatesWhatWindowsNowReports()
        {
            var failure = new ServiceStartTypePartialChangeException(
                ProxiFyreServiceStartType.AutomaticDelayed,
                new System.ComponentModel.Win32Exception(5));
            var result = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                ProxiFyreServiceStartType.AutomaticDelayed,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null,
                    ProxiFyreServiceStartType.Automatic), failure);

            Assert.Multiple(() =>
            {
                Assert.That(result.Success, Is.False);
                Assert.That(result.Message, Does.Contain("only partly changed"));
                Assert.That(result.Message, Does.Contain("The service is now Automatic."));
                Assert.That(result.Message, Does.Not.Contain("could not be changed"));
                Assert.That(result.Message, Does.Contain("not started or stopped"));
                Assert.That(result.Details, Is.Not.Empty);
                Assert.That(result.Status.StartType, Is.EqualTo(ProxiFyreServiceStartType.Automatic));
            });
        }

        [Test]
        public void PartialChangeWithUnreadableFinalTypeSaysSo()
        {
            var failure = new ServiceStartTypePartialChangeException(
                ProxiFyreServiceStartType.Automatic, new System.ComponentModel.Win32Exception(5));
            var unreadable = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                ProxiFyreServiceStartType.Automatic,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped), failure);
            var missing = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                ProxiFyreServiceStartType.Automatic, null, failure);

            Assert.Multiple(() =>
            {
                Assert.That(unreadable.Success, Is.False);
                Assert.That(unreadable.Message, Does.Contain("could not be read"));
                Assert.That(missing.Success, Is.False);
                Assert.That(missing.Status.State, Is.EqualTo(ProxiFyreServiceState.Error));
            });
        }

        [Test]
        public void PartialChangeToManualIsInEffectDespiteStaleDelayedFlag()
        {
            var result = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                ProxiFyreServiceStartType.Manual,
                new ServiceStatusInfo(ProxiFyreServiceState.Running, null,
                    ProxiFyreServiceStartType.Manual),
                new ServiceStartTypePartialChangeException(ProxiFyreServiceStartType.Manual,
                    new System.ComponentModel.Win32Exception(5)));

            Assert.Multiple(() =>
            {
                Assert.That(result.Success, Is.True);
                Assert.That(result.Message, Does.Contain("now Manual"));
                Assert.That(result.Message, Does.Contain("delayed-start"));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed)]
        public void PartialChangeToAutomaticTypeIsInEffectWhenReportedAsRequested(
            ProxiFyreServiceStartType requested)
        {
            var result = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                requested,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null, requested),
                new ServiceStartTypePartialChangeException(requested,
                    new System.ComponentModel.Win32Exception(5)));

            Assert.Multiple(() =>
            {
                Assert.That(result.Success, Is.True);
                Assert.That(result.Message, Does.Contain("now " +
                    ServiceStartTypeMapper.ToDisplayString(requested)));
                Assert.That(result.Message, Does.Contain("the requested startup type is in effect"));
                Assert.That(result.Message, Does.Not.Contain("did not clear"));
                Assert.That(result.Message, Does.Not.Contain("no effect"));
                Assert.That(result.Message, Does.Contain("not started or stopped"));
            });
        }

        [Test]
        public void PartialChangeToManualKeepsStaleDelayedFlagWording()
        {
            var result = ServiceStartTypeChangeEvaluator.EvaluatePartial(
                ProxiFyreServiceStartType.Manual,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null,
                    ProxiFyreServiceStartType.Manual),
                new ServiceStartTypePartialChangeException(ProxiFyreServiceStartType.Manual,
                    new System.ComponentModel.Win32Exception(5)));

            Assert.That(result.Message, Does.Contain(
                "Windows did not clear the old delayed-start setting, which has no effect " +
                "while the service is not Automatic."));
        }

        [Test]
        public void ExpectedCurrentStartTypeAllowsTheChangeOnlyWhenUnchanged()
        {
            var unchanged = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                ProxiFyreServiceStartType.Manual,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null,
                    ProxiFyreServiceStartType.Manual));
            var disabledMeanwhile = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                ProxiFyreServiceStartType.Manual,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped, null,
                    ProxiFyreServiceStartType.Disabled));
            var unreadable = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                ProxiFyreServiceStartType.Disabled,
                new ServiceStatusInfo(ProxiFyreServiceState.Stopped));
            var missing = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                ProxiFyreServiceStartType.Disabled, null);

            Assert.Multiple(() =>
            {
                Assert.That(unchanged, Is.Null);
                Assert.That(disabledMeanwhile, Is.Not.Null);
                Assert.That(disabledMeanwhile.Success, Is.False);
                Assert.That(disabledMeanwhile.Message,
                    Does.Contain("changed from Manual to Disabled"));
                Assert.That(disabledMeanwhile.Message, Does.Contain("No change was made"));
                Assert.That(disabledMeanwhile.Status.StartType,
                    Is.EqualTo(ProxiFyreServiceStartType.Disabled));
                Assert.That(unreadable.Success, Is.False);
                Assert.That(unreadable.Message, Does.Contain("could not be verified"));
                Assert.That(missing.Success, Is.False);
            });
        }

        [Test]
        public void SelectionIsPreservedOnlyWhenTheStartTypeReadFails()
        {
            var installedUnknown = new ServiceStatusInfo(ProxiFyreServiceState.Running);
            var installedKnown = new ServiceStatusInfo(ProxiFyreServiceState.Running, null,
                ProxiFyreServiceStartType.Automatic);
            var unknownShown = new ServiceStartTypeOption(ProxiFyreServiceStartType.Unknown,
                "Unknown", false);

            Assert.Multiple(() =>
            {
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    installedUnknown, ServiceStartTypeOption.Manual), Is.True);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    installedUnknown, new ServiceStartTypeOption(ProxiFyreServiceStartType.Disabled,
                        "Disabled (set outside ProxiFyre)", false)), Is.True);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    installedUnknown, unknownShown), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    installedUnknown, null), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    installedKnown, ServiceStartTypeOption.Manual), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled),
                    ServiceStartTypeOption.Manual), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    new ServiceStatusInfo(ProxiFyreServiceState.Error, "x"),
                    ServiceStartTypeOption.Manual), Is.False);
                Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(
                    new ServiceStatusInfo(ProxiFyreServiceState.DeletionPending),
                    ServiceStartTypeOption.Manual), Is.False);
            });
        }

        // Integration: exercises the real QueryServiceConfig/QueryServiceConfig2 path against
        // built-in Windows services and compares it with ServiceController and the registry.
        [TestCase("EventLog")]
        [TestCase("Winmgmt")]
        [TestCase("Schedule")]
        [TestCase("W32Time")]
        [TestCase("BITS")]
        public void NativeQueryMatchesWindowsForBuiltInServices(string serviceName)
        {
            System.ServiceProcess.ServiceStartMode startMode;
            try
            {
                using (var controller = new System.ServiceProcess.ServiceController(serviceName))
                    startMode = controller.StartType;
            }
            catch (InvalidOperationException)
            {
                Assert.Ignore("The service " + serviceName + " is not installed on this machine.");
                return;
            }

            bool delayed;
            using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                       @"SYSTEM\CurrentControlSet\Services\" + serviceName))
            {
                var value = key?.GetValue("DelayedAutostart");
                delayed = value is int && (int)value != 0;
            }

            ProxiFyreServiceStartType expected;
            switch (startMode)
            {
                case System.ServiceProcess.ServiceStartMode.Automatic:
                    expected = delayed
                        ? ProxiFyreServiceStartType.AutomaticDelayed
                        : ProxiFyreServiceStartType.Automatic;
                    break;
                case System.ServiceProcess.ServiceStartMode.Manual:
                    expected = ProxiFyreServiceStartType.Manual;
                    break;
                case System.ServiceProcess.ServiceStartMode.Disabled:
                    expected = ProxiFyreServiceStartType.Disabled;
                    break;
                default:
                    expected = ProxiFyreServiceStartType.Other;
                    break;
            }

            Assert.That(NativeServiceStartConfiguration.Query(serviceName), Is.EqualTo(expected));
        }

        [Test]
        public void NativeQueryReportsAMissingService()
        {
            var exception = Assert.Throws<System.ComponentModel.Win32Exception>(() =>
                NativeServiceStartConfiguration.Query("ProxiFyreTestMissing" +
                                                      Guid.NewGuid().ToString("N")));
            Assert.That(exception.NativeErrorCode, Is.EqualTo(1060));
        }

        private static ServiceStatusInfo Installed(ProxiFyreServiceStartType startType,
            ProxiFyreServiceState state = ProxiFyreServiceState.Stopped)
        {
            return new ServiceStatusInfo(state, null, startType);
        }

        [Test]
        public void ApplyReportsExternalDisableInsteadOfAskingToReplaceIt()
        {
            // Live run of PR #208: the window showed Manual, Automatic was selected but not
            // applied, then the service was disabled with sc config before Apply.
            var shown = ServiceStartTypeApplyEvaluator.GetShownStartType(
                new ServiceStartTypeOption(ProxiFyreServiceStartType.Manual, "Manual", true),
                Installed(ProxiFyreServiceStartType.Manual));

            var decision = ServiceStartTypeApplyEvaluator.Evaluate(shown,
                Installed(ProxiFyreServiceStartType.Disabled), ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(shown, Is.EqualTo(ProxiFyreServiceStartType.Manual));
                Assert.That(decision.Action, Is.EqualTo(ServiceStartTypeApplyAction.ChangedOutside));
                Assert.That(decision.WritesStartType, Is.False);
                Assert.That(decision.Message, Is.EqualTo(
                    "The service startup type changed from Manual to Disabled outside ProxiFyreUI " +
                    "before the change could be applied. No change was made; review the current " +
                    "startup type and try again."));
                Assert.That(decision.Message, Is.EqualTo(
                    ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                        ProxiFyreServiceStartType.Manual,
                        Installed(ProxiFyreServiceStartType.Disabled)).Message));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Manual, ProxiFyreServiceStartType.Automatic,
            ProxiFyreServiceStartType.AutomaticDelayed)]
        [TestCase(ProxiFyreServiceStartType.Automatic, ProxiFyreServiceStartType.Manual,
            ProxiFyreServiceStartType.AutomaticDelayed)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, ProxiFyreServiceStartType.Disabled,
            ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.Disabled, ProxiFyreServiceStartType.Manual,
            ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.Manual, ProxiFyreServiceStartType.Automatic,
            ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.Disabled, ProxiFyreServiceStartType.Other,
            ProxiFyreServiceStartType.Manual)]
        public void ApplyRefusesWhenTheFreshStartTypeDiffersFromTheShownOne(
            ProxiFyreServiceStartType shown, ProxiFyreServiceStartType fresh,
            ProxiFyreServiceStartType requested)
        {
            var decision = ServiceStartTypeApplyEvaluator.Evaluate(shown, Installed(fresh),
                requested);

            Assert.Multiple(() =>
            {
                Assert.That(decision.Action, Is.EqualTo(ServiceStartTypeApplyAction.ChangedOutside));
                Assert.That(decision.WritesStartType, Is.False);
                Assert.That(decision.Message, Does.Contain("changed from " +
                    ServiceStartTypeMapper.ToDisplayString(shown) + " to " +
                    ServiceStartTypeMapper.ToDisplayString(fresh) + " outside ProxiFyreUI"));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Disabled, ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.Disabled, ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.Other, ProxiFyreServiceStartType.AutomaticDelayed)]
        public void ApplyKeepsTheConfirmationWhenTheOutsideTypeWasAlreadyShown(
            ProxiFyreServiceStartType shown, ProxiFyreServiceStartType requested)
        {
            var shownOption = ServiceStartTypeSelectionEvaluator.Evaluate(Installed(shown)).Current;
            var shownStartType = ServiceStartTypeApplyEvaluator.GetShownStartType(shownOption,
                Installed(shown));

            var decision = ServiceStartTypeApplyEvaluator.Evaluate(shownStartType,
                Installed(shown), requested);

            Assert.Multiple(() =>
            {
                Assert.That(shownOption.Text, Does.EndWith("(set outside ProxiFyre)"));
                Assert.That(shownStartType, Is.EqualTo(shown));
                Assert.That(decision.Action,
                    Is.EqualTo(ServiceStartTypeApplyAction.ConfirmOutsideType));
                Assert.That(decision.WritesStartType, Is.True);
                Assert.That(decision.ExpectedCurrentStartType, Is.EqualTo(shown));
            });
        }

        [TestCase(ProxiFyreServiceStartType.Manual, ProxiFyreServiceStartType.Automatic)]
        [TestCase(ProxiFyreServiceStartType.Manual, ProxiFyreServiceStartType.AutomaticDelayed)]
        [TestCase(ProxiFyreServiceStartType.Automatic, ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.AutomaticDelayed, ProxiFyreServiceStartType.Automatic)]
        public void ApplyProceedsWhenTheShownStartTypeIsUnchanged(
            ProxiFyreServiceStartType shown, ProxiFyreServiceStartType requested)
        {
            var decision = ServiceStartTypeApplyEvaluator.Evaluate(shown,
                Installed(shown, ProxiFyreServiceState.Running), requested);

            Assert.Multiple(() =>
            {
                Assert.That(decision.Action, Is.EqualTo(ServiceStartTypeApplyAction.Apply));
                Assert.That(decision.ExpectedCurrentStartType, Is.EqualTo(shown));
                Assert.That(decision.Message, Is.Null);
            });
        }

        [Test]
        public void ApplyReportsAlreadySelectedOnlyWhenTheShownTypeIsUnchanged()
        {
            var unchanged = ServiceStartTypeApplyEvaluator.Evaluate(
                ProxiFyreServiceStartType.Automatic, Installed(ProxiFyreServiceStartType.Automatic),
                ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(unchanged.Action, Is.EqualTo(ServiceStartTypeApplyAction.AlreadySelected));
                Assert.That(unchanged.Message,
                    Is.EqualTo("The ProxiFyre service startup type is already Automatic."));
            });
        }

        [Test]
        public void ApplyUsesTheDisplayedStatusWhenNoShownOptionIsRecorded()
        {
            var manual = ServiceStartTypeApplyEvaluator.GetShownStartType(null,
                Installed(ProxiFyreServiceStartType.Manual));
            var disabled = ServiceStartTypeApplyEvaluator.GetShownStartType(null,
                Installed(ProxiFyreServiceStartType.Disabled));
            var missing = ServiceStartTypeApplyEvaluator.GetShownStartType(null,
                new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled));

            Assert.Multiple(() =>
            {
                Assert.That(manual, Is.EqualTo(ProxiFyreServiceStartType.Manual));
                Assert.That(disabled, Is.EqualTo(ProxiFyreServiceStartType.Disabled));
                Assert.That(missing, Is.EqualTo(ProxiFyreServiceStartType.Unknown));
            });
        }

        [Test]
        public void ApplyKeepsTheShownTypeWhenOnlyTheStartTypeReadFailed()
        {
            // The selector keeps showing Manual while only the startup type read fails.
            var unreadable = Installed(ProxiFyreServiceStartType.Unknown);
            Assert.That(ServiceStartTypeSelectionEvaluator.ShouldPreserveSelection(unreadable,
                ServiceStartTypeOption.Manual), Is.True);

            var shown = ServiceStartTypeApplyEvaluator.GetShownStartType(
                ServiceStartTypeOption.Manual, unreadable);

            Assert.That(shown, Is.EqualTo(ProxiFyreServiceStartType.Manual));
        }

        [TestCase(ProxiFyreServiceStartType.Manual)]
        [TestCase(ProxiFyreServiceStartType.Disabled)]
        public void ApplyMakesNoChangeWhenTheFreshStartTypeCannotBeRead(
            ProxiFyreServiceStartType shown)
        {
            var decision = ServiceStartTypeApplyEvaluator.Evaluate(shown,
                Installed(ProxiFyreServiceStartType.Unknown), ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(decision.Action,
                    Is.EqualTo(ServiceStartTypeApplyAction.CurrentUnreadable));
                Assert.That(decision.WritesStartType, Is.False);
                Assert.That(decision.Message, Does.Contain("No change was made"));
            });
        }

        [Test]
        public void ApplyMakesNoChangeWhenNoKnownStartTypeWasShown()
        {
            var decision = ServiceStartTypeApplyEvaluator.Evaluate(
                ProxiFyreServiceStartType.Unknown, Installed(ProxiFyreServiceStartType.Manual),
                ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(decision.Action,
                    Is.EqualTo(ServiceStartTypeApplyAction.CurrentUnreadable));
                Assert.That(decision.WritesStartType, Is.False);
            });
        }

        [Test]
        public void ApplyReportsAMissingOrDeletingServiceBeforeComparingStartTypes()
        {
            var missing = ServiceStartTypeApplyEvaluator.Evaluate(ProxiFyreServiceStartType.Manual,
                new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled),
                ProxiFyreServiceStartType.Automatic);
            var deleting = ServiceStartTypeApplyEvaluator.Evaluate(ProxiFyreServiceStartType.Manual,
                Installed(ProxiFyreServiceStartType.Manual, ProxiFyreServiceState.DeletionPending),
                ProxiFyreServiceStartType.Automatic);

            Assert.Multiple(() =>
            {
                Assert.That(missing.Action, Is.EqualTo(ServiceStartTypeApplyAction.NotInstalled));
                Assert.That(missing.WritesStartType, Is.False);
                Assert.That(missing.Message, Does.StartWith("The ProxiFyre service is not installed."));
                Assert.That(deleting.Action, Is.EqualTo(ServiceStartTypeApplyAction.DeletionPending));
                Assert.That(deleting.WritesStartType, Is.False);
            });
        }

        private sealed class RecordingStartConfigurationApi : IServiceStartConfigurationApi
        {
            public List<string> Calls { get; } = new List<string>();
            public bool FailStartType { get; set; }
            public bool FailDelayed { get; set; }

            public void ChangeStartType(uint nativeStartType)
            {
                Calls.Add("start:" + nativeStartType);
                if (FailStartType)
                    throw new System.ComponentModel.Win32Exception(5);
            }

            public void ChangeDelayedAutoStart(bool delayedAutoStart)
            {
                Calls.Add("delayed:" + delayedAutoStart);
                if (FailDelayed)
                    throw new System.ComponentModel.Win32Exception(5);
            }
        }
    }
}
