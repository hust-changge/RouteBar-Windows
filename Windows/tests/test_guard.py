"""All administrative changes and policy reads here use an in-memory double."""
import base64
import copy
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import apps, compat, guard, guard_firewall as firewall, guard_ui  # noqa: E402

READ_INVENTORY = firewall.scan


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(compat, "DATA", self.data))
        self.enterContext(patch.object(compat, "FROZEN", True))
        self.enterContext(patch.dict(os.environ, ROUTEBAR_HOME=""))
        self.enterContext(patch.object(guard.force, "elevated", return_value=False))
        self.enterContext(patch.object(guard.force, "status", return_value=dict(locked=False)))
        self.enterContext(patch.object(guard, "_cache", None))
        self.state = dict(ready=True, rows=[])
        self.scan = self.enterContext(patch.object(firewall, "scan", side_effect=lambda: copy.deepcopy(self.state)))
        self.edit = self.enterContext(patch.object(firewall, "edit", side_effect=self.apply))
        self.exe = self.data / "示例 app.exe"
        self.exe.touch()
        self.exe.with_name("chrome_100_percent.pak").touch()
        self.row = dict(apps.describe(dict(path=str(self.exe))), port=17900, running=False)
        self.apps = self.enterContext(patch.object(apps, "status", return_value=[self.row]))
        self.enterContext(patch.object(apps, "load", side_effect=lambda: self.apps.return_value))
        self.batch = self.enterContext(patch.object(firewall, "edit_many", side_effect=self.apply_batch))
        self.marker = guard._marker(self.row)

    def apply_batch(self, pairs, enable):
        for key, path in pairs:
            self.apply(key, path, enable)

    def helper(self, relative):
        path = self.exe.parent / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return str(path)

    def apply(self, key, path, enable):
        if enable:
            for store in ("ActiveStore", "PersistentStore"):
                self.state["rows"].append(dict(store=store, path=path, name=key, own=True, full=True))
        else:
            self.state["rows"] = [r for r in self.state["rows"] if r["name"] != key]

    def test_unmanaged_fast_path_and_ineligible(self):
        self.assertEqual(guard.status(self.row)["state"], "off")
        self.assertIsNone(guard.require_ready(self.row))
        guard.require_clear()
        guard.require_unmanaged(self.row)
        for row in (dict(self.row, forced=False), dict(self.row, aumid="store"), dict(self.row, id="../other")):
            self.assertEqual(guard.status(row)["state"], "unsupported")
        self.scan.assert_not_called()
        self.edit.assert_not_called()

    def test_bound_guard_cached_and_revalidated_before_launch(self):
        guard.change(self.row, True)
        self.assertTrue(self.marker.exists())
        self.scan.reset_mock()
        self.assertEqual(guard.status(self.row)["state"], "on")
        self.scan.assert_not_called()
        self.assertEqual(guard.require_ready(self.row), self.exe.resolve())
        self.scan.assert_called_once()
        with self.assertRaises(guard._ERROR):
            guard.require_unmanaged(self.row)
        with self.assertRaises(guard._ERROR):
            guard.require_clear()
        guard.change(self.row, False)
        self.assertEqual(guard.status(self.row)["state"], "off")
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.state["rows"], [])

    def test_guard_survives_every_entry_point_and_manual_check_is_fresh(self):
        from routebar_win import force, service
        self.row.update(launchState="idle", warning="", proxied=0, direct=0)
        guard.change(self.row, True)
        self.state["rows"] = []  # removal outside RouteBar after the previous cached read
        self.assertEqual(guard.status(self.row)["state"], "on")
        with patch.object(apps, "load", return_value=[self.row]), \
                patch.object(service.force, "status", return_value=dict(locked=False, enabled=False)), \
                patch.object(service.lanes, "list_lanes", return_value=[
                    dict(port=17900, online=True, ip="192.0.*.*")]), \
                patch.object(service.subscriptions, "catalog", return_value=[]), \
                patch.object(service.globalgate, "status", return_value={}), \
                patch.object(service, "_verified"), patch.object(apps, "save") as save, \
                patch.object(apps.subprocess, "Popen") as start:
            result = service.perform("inspect", id=self.row["id"], expectedPort=17900)
            self.assertTrue(result["alert"])
            self.assertIn("防直连", result["title"])
            with self.assertRaisesRegex(guard._ERROR, "防直连"):
                service.perform("launch", id=self.row["id"], verify=True)
            with self.assertRaisesRegex(guard._ERROR, "防直连"):
                service.perform("assign", target=dict(id=self.row["id"]), port=0)
            with self.assertRaisesRegex(guard._ERROR, "防直连"):
                force._preflight()
            save.assert_not_called()
            start.assert_not_called()

    def test_only_selected_path_removed(self):
        guard.change(self.row, True)
        other = self.exe.with_name("another.exe")
        other.touch()
        another = dict(apps.describe(dict(path=str(other))), port=17900, running=False)
        self.apps.return_value.append(another)
        guard.change(another, True)
        guard.change(self.row, False)
        self.assertEqual(guard.require_ready(another), other.resolve())
        self.assertEqual({r["path"] for r in self.state["rows"]}, {str(other.resolve())})

    def test_external_policy_change_or_missing_rule_never_silently_allows_launch(self):
        guard.change(self.row, True)
        original = self.state["rows"]
        for bad in ([], original[1:], original[:1], original + original[:1],
                    [original[0], dict(original[1], full=False)], [dict(original[0], own=False), original[1]],
                    [dict(original[0], path="different"), original[1]]):
            self.state["rows"] = bad
            with self.assertRaises(guard._ERROR):
                guard.require_ready(self.row)
            self.assertEqual(guard.status(self.row)["state"], "issue")
        self.state.update(ready=False, rows=original)
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        self.assertTrue(self.marker.exists())
        guard.change(self.row, False)
        self.assertFalse(self.marker.exists())

    def test_explicit_recovery_after_missing_rule(self):
        guard.change(self.row, True)
        self.state["rows"].clear()
        guard.change(self.row, False)
        self.assertFalse(self.marker.exists())
        self.edit.assert_called_once()

    def test_bounded_discovery_excludes_unrelated_links_and_other_apps(self):
        expected = [self.helper("小程序.exe"), self.helper("helpers/Renderer.exe"),
                    self.helper("125.0.1234.5/printer.EXE")]
        for name in ("other/browser.exe", "resources/nested/private.exe", "vpn.exe",
                     "cmd.exe", "rundll32.exe", "RouteBar.exe", "mihomo.exe", "%temp%.exe", "image.exe.txt"):
            self.helper(name)
        bound = self.helper("other.exe")
        self.apps.return_value.append(apps.describe(dict(path=bound)))
        source = Path(self.helper("source.exe"))
        source.with_name("alias.exe").hardlink_to(source)
        self.assertEqual(guard.candidates(self.row), sorted(expected, key=str.lower))
        with patch.dict(os.environ, LOCALAPPDATA=str(self.exe.parent)):
            with self.assertRaises(guard._ERROR):
                guard.candidates(self.row)
        for rejected in (bound, str(source), str(source.with_name("alias.exe")),
                         str(self.exe), str(self.exe.parent / ".." / "wrong.exe"),
                         r"\\server\other.exe", r"C:\Windows\System32\cmd.exe",
                         str(self.exe.with_name("vpn.exe"))):
            with self.subTest(path=rejected), self.assertRaises(guard._ERROR):
                guard.change(self.row, True, [rejected], reviewed=[*expected, rejected])
        self.batch.assert_not_called()
        self.edit.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_no_linked_subdirectory_or_main_allowed(self):
        helper = Path(self.helper("bin/tool.exe"))
        original = Path.lstat

        def fake_link(path):
            info = original(path)
            if path == folder:
                return Mock(st_mode=info.st_mode, st_file_attributes=0x400)
            return info

        with patch.object(Path, "lstat", fake_link):
            folder = helper.parent
            self.assertEqual(guard.candidates(self.row), [])
            with self.assertRaises(guard._ERROR):
                guard.change(self.row, True, [str(helper)])
            folder = self.exe.parent
            with self.assertRaises(guard._ERROR):
                guard.change(self.row, True)
        self.batch.assert_not_called()
        self.edit.assert_not_called()

    def test_helper_selection_rechecked_before_authorization(self):
        new = self.helper("update.exe")
        for selected, reviewed in (([], []), ([new, new], [new]), ([new], []), ([], [new, new])):
            with self.assertRaises(guard._ERROR):
                guard.change(self.row, True, selected, reviewed=reviewed)
        many = [self.helper(f"helper-{i}.exe") for i in range(guard.MAX_HELPERS + 1)]
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True, many, reviewed=[new, *many])
        self.assertFalse(self.marker.exists())
        self.edit.assert_not_called()
        self.batch.assert_not_called()

    def test_group_one_authorization_reviewed_exclusions_and_new_helpers(self):
        helper = self.helper("resources/tool.exe")
        ignored = self.helper("updater.exe")
        guard.change(self.row, True, [helper], reviewed=guard.candidates(self.row))
        pairs = guard._pairs(self.row)
        self.batch.assert_called_once_with(pairs, True)
        self.edit.assert_not_called()
        self.assertEqual([p for _, p in pairs], [str(self.exe), helper])
        self.assertEqual(len({k for k, _ in pairs}), 2)
        self.assertNotIn(helper.encode("utf-16le"), self.marker.read_bytes())
        state = guard.status(self.row)
        self.assertEqual((state["state"], state["helpers"], state["uncovered"]), ("on", [helper], [ignored]))
        self.assertIn("未保护", state["message"])
        self.assertEqual(guard.require_ready(self.row), self.exe)
        added = self.helper("new.exe")
        state = guard.status(self.row)
        self.assertEqual(state["state"], "issue")
        self.assertTrue(state["managed"])
        self.assertCountEqual(state["uncovered"], [ignored, added])
        with self.assertRaisesRegex(guard._ERROR, "未确认"):
            guard.require_ready(self.row)
        self.batch.assert_called_once()
        Path(helper).unlink()
        self.exe.unlink()
        self.assertEqual(guard.recorded_helpers(self.row), [helper])
        for stale in ([], [added]):
            with self.assertRaises(guard._ERROR):
                guard.change(self.row, False, helpers=stale)
        self.batch.assert_called_once()
        guard.change(self.row, False, helpers=[helper])
        self.batch.assert_called_with(pairs, False)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.state["rows"], [])

    def test_unverified_helper_or_other_owner_stops_launch_and_unsafe_removal(self):
        helper = self.helper("helper.exe")
        guard.change(self.row, True, [helper])
        other = dict(self.state["rows"][-1])
        for change in (dict(own=False), dict(path=str(self.exe)), dict(full=False)):
            self.state["rows"][-1] = dict(other, **change)
            with self.assertRaises(guard._ERROR):
                guard.require_ready(self.row)
            self.assertEqual(guard.status(self.row)["state"], "issue")
            if "full" not in change:
                with self.assertRaises(guard._ERROR):
                    guard.change(self.row, False)
                self.batch.assert_called_once()
        self.state["rows"][-1] = other
        self.apps.return_value.append(apps.describe(dict(path=helper)))
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        guard.change(self.row, False)
        self.assertFalse(self.marker.exists())

    def test_group_interrupted_create_and_remove_recover_only_remaining_rules(self):
        helpers = [self.helper("a.exe"), self.helper("b.exe")]

        def partial(pairs, enable):
            self.apply_batch(pairs[:2] if enable else pairs[:1], enable)
            raise OSError("interrupted")

        self.batch.side_effect = partial
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True, helpers)
        self.assertTrue(self.marker.exists())
        self.assertEqual(guard.status(self.row, fresh=True)["state"], "issue")
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertTrue(self.marker.exists())
        remaining = guard._pairs(self.row)[1]
        guard.change(self.row, False)
        self.edit.assert_called_once_with(*remaining, False)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.state["rows"], [])

    def test_failed_group_removal_immediately_invalidates_positive_cache(self):
        def interrupted(pairs, enable):
            self.apply_batch(pairs[:1], enable)
            raise OSError("interrupted")

        guard.change(self.row, True, [self.helper("a.exe")])
        self.assertEqual(guard.status(self.row)["state"], "on")
        self.batch.side_effect = interrupted
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertEqual(guard.status(self.row)["state"], "issue")
        self.assertTrue(self.marker.exists())

    def test_group_cancellation_does_not_forget_preexisting_rules(self):
        helper = self.helper("a.exe")
        self.batch.side_effect = firewall.Cancelled()
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True, [helper])
        self.assertFalse(self.marker.exists())
        self.batch.side_effect = self.apply_batch
        guard.change(self.row, True, [helper])
        self.batch.side_effect = firewall.Cancelled()
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertEqual(guard.status(self.row)["state"], "on")
        self.assertTrue(self.marker.exists())

    def test_legacy_marker_still_verified_and_released(self):
        nonce = b"v1-legacy-secret"
        self.marker.write_bytes(guard.win32.protect(nonce, guard._entropy(self.row)))
        key = firewall.prefix() + self.row["id"] + "." + nonce.hex()
        self.apply(key, str(self.exe), True)
        self.assertEqual(guard.recorded_helpers(self.row), [])
        self.assertEqual(guard.require_ready(self.row), self.exe)
        self.helper("added-by-update.exe")
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        guard.change(self.row, False)
        self.edit.assert_called_once_with(key, str(self.exe), False)
        self.assertFalse(self.marker.exists())

    def test_strict_change_requires_new_confirmation_except_legacy_basic(self):
        with self.assertRaises(guard._ERROR):
            guard.change(dict(self.row, strict=True), True)
        self.edit.assert_not_called()
        self.row.pop("strict", None)
        guard.change(dict(self.row, strict=False), True)
        self.row["strict"] = True
        with self.assertRaises(guard._ERROR):
            guard.change(dict(self.row, strict=False), False)
        self.assertTrue(self.marker.exists())
        guard.change(self.row, False)
        self.assertFalse(self.marker.exists())

    def test_removed_or_updated_executable_can_be_released(self):
        guard.change(self.row, True)
        with patch.object(apps, "_latest", return_value=self.exe.parent / "new.exe"):
            with self.assertRaises(guard._ERROR):
                guard.require_ready(self.row)
        self.exe.unlink()
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        guard.change(self.row, False)
        self.assertFalse(self.marker.exists())

    def test_altered_ownership_or_corrupt_intent_no_removal(self):
        guard.change(self.row, True)
        self.state["rows"][0]["own"] = False
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.state["rows"][0]["own"] = True
        self.marker.write_bytes(b"corrupt")
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertEqual(guard.status(self.row)["state"], "issue")
        self.edit.assert_called_once()

    def test_cancellation_restores_intent(self):
        self.edit.side_effect = firewall.Cancelled()
        with self.assertRaisesRegex(guard._ERROR, "未授权"):
            guard.change(self.row, True)
        self.assertFalse(self.marker.exists())
        self.edit.side_effect = self.apply
        guard.change(self.row, True)
        self.edit.side_effect = firewall.Cancelled()
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertTrue(self.marker.exists())

    def test_interrupted_change_or_read_error_keeps_intent(self):
        self.edit.side_effect = OSError("private data")
        with self.assertRaises(guard._ERROR) as err:
            guard.change(self.row, True)
        self.assertNotIn("private", str(err.exception))
        self.assertTrue(self.marker.exists())
        self.scan.side_effect = subprocess.TimeoutExpired("private data", 1)
        with self.assertRaises(guard._ERROR):
            guard.require_ready(self.row)
        self.assertEqual(guard.status(self.row)["state"], "issue")
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, False)
        self.assertTrue(self.marker.exists())

    def test_stale_binding_running_app_tun_or_disabled_policy_no_uac(self):
        for row in (dict(self.row, id="other"), dict(self.row, port=17902), dict(self.row, path="other.exe")):
            with self.assertRaises(guard._ERROR):
                guard.change(row, True)
        self.row["running"] = True
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True)
        self.row["running"] = False
        with patch.object(guard.force, "status", return_value={"locked": True}):
            with self.assertRaises(guard._ERROR):
                guard.change(self.row, True)
        self.state["ready"] = False
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True)
        self.edit.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_reject_ineligible_or_changed_executable(self):
        for name in ("vpn.exe", "routebar.exe", "mihomo.exe", "proxy.exe", "a%appdata%.exe"):
            path = self.exe.with_name(name)
            path.touch()
            row = dict(self.row, path=str(path), id=guard.hashlib.sha256(str(path).lower().encode()).hexdigest()[:16])
            with self.assertRaises(guard._ERROR):
                guard._path(row)
        self.exe.with_name("chrome_100_percent.pak").unlink()
        with self.assertRaises(guard._ERROR):
            guard.change(self.row, True)
        self.edit.assert_not_called()

    def test_reject_untrusted_runtime(self):
        for reject in (patch.object(compat, "FROZEN", False), patch.object(guard.force, "elevated", return_value=True),
                       patch.dict(os.environ, ROUTEBAR_HOME=str(self.data))):
            with reject, self.assertRaises(guard._ERROR):
                guard.change(self.row, True)
        self.edit.assert_not_called()

    def test_inventory_with_sample_netsecurity_objects(self):
        # Mock every read. No NetSecurity module imported or system rules accessed.
        objects = r"""
function Get-NetFirewallProfile { 1..3 | ForEach-Object { @{Enabled='True'} } }
function Get-NetFirewallRule {
    @{Name='test'; Group=$group; Description='test'; DisplayName='RouteBar App Guard test';
      Direction='Outbound'; Action='Block'; PolicyStoreSourceType='Local'; Enabled='True';
      Profile='Any'; EnforcementStatus='Full'}
}
function Get-NetFirewallApplicationFilter { @{Program='app.exe';Package=''} }
function Get-NetFirewallAddressFilter { @{LocalAddress='Any';RemoteAddress=$addr} }
function Get-NetFirewallPortFilter { @{Protocol='Any';LocalPort='Any';RemotePort='Any'} }
function Get-NetFirewallSecurityFilter {
    @{LocalUser='Any';RemoteUser='Any';RemoteMachine='Any';Authentication='NotRequired'}
}
function Get-NetFirewallServiceFilter { @{Service='Any'} }
function Get-NetFirewallInterfaceFilter { @{InterfaceAlias='Any'} }
function Get-NetFirewallInterfaceTypeFilter { @{InterfaceType='Any'} }
"""
        setup = firewall._SETUP[firewall._SETUP.index("$group ="):] + objects
        with patch.object(firewall, "_SETUP", setup):
            result = READ_INVENTORY()
        self.assertTrue(result["ready"])
        self.assertEqual({r["store"] for r in result["rows"]}, {"ActiveStore", "PersistentStore"})
        for row in result["rows"]:
            self.assertTrue(row["full"] and row["own"])

    def test_profile_enforcement_statuses(self):
        # Exercise the production PowerShell predicate on in-memory CIM instances.
        # No network access, policy reads, firewall changes or admin privileges.
        fn = firewall._SCAN.partition("$profiles =")[0]
        script = fn + r"""
function Test-Codes([uint16[]]$codes) {
    $rule = [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_NetFirewallRule')
    try {
        $property = [Microsoft.Management.Infrastructure.CimProperty]::Create(
            'EnforcementStatus', $codes, 'UInt16Array', 'None')
        $rule.CimInstanceProperties.Add($property)
        Test-Enforced $rule
    } finally { $rule.Dispose() }
}
@(
    Test-Codes @(5,1,1,1)
    Test-Codes @(1)
    Test-Codes @(1,5)
    Test-Codes @(5,5)
    Test-Codes @(5,7,1,1)
    Test-Codes @(1,2)
    Test-Codes @(0,1)
    Test-Codes @(1,65535)
    Test-Codes @()
    Test-Enforced @{EnforcementStatus='ProfileInactive,Enforced,Enforced,Enforced'}
    Test-Enforced @{EnforcementStatus=@('InactiveProfile','Full')}
    Test-Enforced @{EnforcementStatus='Full,Unknown'}
    Test-Enforced @{EnforcementStatus='1,5,2'}
    Test-Enforced @{EnforcementStatus='ProfileInactive'}
    Test-Enforced @{EnforcementStatus='Full,'}
    Test-Enforced @{}
) | ConvertTo-Json -Compress
"""
        with patch.object(firewall, "_SETUP", "$ErrorActionPreference = 'Stop'\n"):
            result = subprocess.run([firewall._powershell(), *firewall._args(script)], capture_output=True,
                                    creationflags=compat.NO_WINDOW, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout), [
            True, True, True, False, False, False, False, False, False,
            True, True, False, False, False, False, False])

    def test_exact_coverage_across_address_renderings(self):
        all_v4 = ipaddress.IPv4Network("0.0.0.0/0")
        loopback = ipaddress.IPv4Network("127.0.0.0/8")
        v4 = ",".join(str(net) for net in all_v4.address_exclude(loopback))
        v6 = "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        self.assertTrue(firewall._coverage(v4 + "," + v6))
        expanded = v6.replace("::2", "0000:0000:0000:0000:0000:0000:0000:0002")
        first = f"{all_v4.network_address}-{loopback.network_address - 1}"
        second = f"{loopback.broadcast_address + 1}-{all_v4.broadcast_address}"
        self.assertTrue(firewall._coverage(",".join([expanded, second, first])))
        for bad in ("Any", "", None, v6, v4, v4 + ",::/0", v4 + "," + v6.replace("::2", "::3"),
                    v4 + "," + v6 + ",127.0.0.1", v4 + ",::2-127.0.0.1"):
            self.assertFalse(firewall._coverage(bad))

    def test_encoded_data_never_forms_a_command(self):
        key = firewall.prefix() + self.row["id"] + "." + "f"*32
        hostile = r"C:\A'$(write-output x);#\测试.exe"
        args = firewall._edit_args(key, hostile, True)
        script = base64.b64decode(args[-1]).decode("utf-16le")
        self.assertNotIn(hostile, script)
        self.assertIn(firewall._encoded(hostile), script)
        self.assertNotIn("Invoke-Expression", script)
        self.assertIn("-NoProfile", args)
        for bad in (key+"*", key+"\n", key.upper(), "x'; #"):
            with self.assertRaises(ValueError):
                firewall._edit_args(bad, hostile, False)
        # Parse the command as inert text only. No execution of the payload.
        code = ("$text=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + args[-1] + "'));"
                "$t=$null; $e=$null; [void][Management.Automation.Language.Parser]::ParseInput("
                "$text,[ref]$t,[ref]$e); exit $e.Count")
        subprocess.run([firewall._powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", code],
                       check=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)

    def test_batch_script_authorizes_all_before_removal_without_netsecurity(self):
        # Execute only in-memory PowerShell test doubles. No NetSecurity
        # import, no administrative process and no operating system rules.
        script = r"""
$ErrorActionPreference = 'Stop'
$script:rules = @{}
function Get-NetFirewallRule($Name, $PolicyStore) {
    foreach ($entry in $script:rules.Values) { if ($entry.Name -like $Name) { $entry } }
}
function Get-NetFirewallApplicationFilter { process { $_ } }
function New-NetFirewallRule {
    param($Name,$DisplayName,$Group,$Description,$Direction,$Action,$Program)
    $script:rules[$Name] = @{Name=$Name;DisplayName=$DisplayName;Group=$Group;
        Description=$Description;Direction=$Direction;Action=$Action;Program=$Program;
        PolicyStoreSourceType='Local'}
}
function Remove-NetFirewallRule($InputObject, $Confirm) {
    $script:rules.Remove($InputObject.Name)
}
"""
        pairs = [(firewall.prefix() + self.row["id"] + "." + str(i)*32, path)
                 for i, path in enumerate([str(self.exe), self.helper("app/内部'$(throw 1).exe")])]
        script += firewall._SETUP[firewall._SETUP.index("$group ="):]
        script += firewall._batch_script(pairs, True)
        script += r"""
if ($script:rules.Count -ne 2) { exit 1 }
$last = $script:rules[$items[1].key]
$old = $last.Program
$last.Program = 'changed'
try {
""" + firewall._batch_script(pairs, False) + r"""
    exit 2
} catch { if ($_.Exception.Message -ne 'path') { exit 3 } }
if ($script:rules.Count -ne 2) { exit 4 }
$last.Program = $old
""" + firewall._batch_script(pairs, False) + r"""
if ($script:rules.Count -ne 0) { exit 5 }
"""
        with patch.object(firewall, "_SETUP", ""):
            subprocess.run([firewall._powershell(), *firewall._args(script)], check=True,
                           timeout=10, capture_output=True, creationflags=compat.NO_WINDOW)

    def test_longest_batch_fits_command_line_and_rejects_duplicates(self):
        prefix = firewall.prefix() + self.row["id"] + "."
        pairs = [(prefix + f"{i:032x}", "C:\\" + "a"*251 + f"{i:02}.exe")
                 for i in range(guard.MAX_HELPERS + 1)]
        args = firewall._args(firewall._batch_script(pairs, True))
        self.assertLess(len(" ".join(args)) + len(str(firewall._powershell())), 32760)
        for extra in (pairs[0], (prefix+"a"*32, pairs[0][1]),
                      (prefix+"b"*32, r"C:\dir\*.exe"), (prefix+"C"*32, r"C:\x.exe")):
            with self.assertRaises(ValueError):
                firewall._batch_script([pairs[0], extra], True)

    def test_user_cancellation_never_starts_background_job(self):
        window = Mock(busy=False, data={})
        with patch.object(guard_ui, "_consent", return_value=False):
            guard_ui.manage(window, dict(self.row, guard=guard.status(self.row)))
        window.background.assert_not_called()
        self.edit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
