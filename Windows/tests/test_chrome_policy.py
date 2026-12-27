"""Chrome policy lifecycle with only in-memory keys, no elevation or browser."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with patch.dict(os.environ, ROUTEBAR_HOME=HOME.name):
    from routebar_win import chrome_policy as policy
    from routebar_win.compat import lanes


class Key(tuple):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class MemoryRegistry:
    """Case-insensitive keys and values. Fake roots cannot be native handles."""
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE = "HKCU", "HKLM"
    KEY_READ, KEY_SET_VALUE, KEY_WRITE, KEY_CREATE_SUB_KEY = 0x20019, 2, 0x20006, 4
    REG_SZ, REG_EXPAND_SZ, REG_DWORD = 1, 2, 4

    def __init__(self):
        self.keys = {}

    @staticmethod
    def _key(root, path):
        base = root if isinstance(root, Key) else (root,)
        return Key((*base, *filter(None, (path or "").lower().split("\\"))))

    def OpenKey(self, root, sub_key, reserved=0, access=KEY_READ):
        key = self._key(root, sub_key)
        if key not in self.keys:
            raise FileNotFoundError
        return key

    def CreateKeyEx(self, root, sub_key, reserved=0, access=KEY_WRITE):
        key = self._key(root, sub_key)
        for i in range(1, len(key) + 1):
            self.keys.setdefault(Key(key[:i]), {})
        return key

    def _children(self, key):
        return [child[-1] for child in self.keys if child[:-1] == key]

    def QueryInfoKey(self, key):
        return len(self._children(key)), len(self.keys[key]), 0

    def EnumKey(self, key, index):
        return self._children(key)[index]

    def EnumValue(self, key, index):
        name = list(self.keys[key])[index]
        return name, *self.keys[key][name]

    def QueryValueEx(self, key, name):
        try:
            return self.keys[key][name.lower()]
        except KeyError:
            raise FileNotFoundError from None

    def SetValueEx(self, key, name, reserved, kind, value):
        self.keys[key][name.lower()] = value, kind

    def DeleteValue(self, key, name):
        self.QueryValueEx(key, name)
        del self.keys[key][name.lower()]

    def DeleteKey(self, root, sub_key, *args, **kwargs):
        key = self.OpenKey(root, sub_key)
        if self._children(key):
            raise PermissionError
        del self.keys[key]

    CreateKey = CreateKeyEx
    OpenKeyEx = OpenKey
    DeleteKeyEx = DeleteKey


class ChromePolicy(unittest.TestCase):
    def setUp(self):
        self.reg = MemoryRegistry()
        self.enterContext(patch.object(policy, "winreg", self.reg))
        self.signer = self.enterContext(patch.object(policy.codex_signer, "organization", return_value="Google LLC"))
        self.user, self.machine = self.reg.HKEY_CURRENT_USER, self.reg.HKEY_LOCAL_MACHINE
        self.record = dict(main=str(Path(HOME.name) / "Chrome.exe"), chromePolicy=True,
                           nonce="b" * 32, ingress=19222)

    def write(self, path, name, value, *, root=None, kind=None):
        key = self.reg.CreateKeyEx(root or self.user, path)
        self.reg.SetValueEx(key, name, 0, kind or self.reg.REG_SZ, value)

    def read(self, path, name):
        try:
            return self.reg.QueryValueEx(self.reg.OpenKey(self.user, path), name)
        except FileNotFoundError:
            return None

    def assert_no_binding(self):
        self.assertIsNone(self.read(policy._CHROME, policy._NAME))
        self.assertIsNone(self.read(policy._OWNER, policy._TOKEN))

    def test_install_verify_and_remove_even_after_browser_uninstall(self):
        self.write(policy._CHROME, "HomepageLocation", "about:blank")
        self.write(policy._OWNER, "OtherBinding", "unrelated")
        before = deepcopy(self.reg.keys)
        policy.preflight(self.record)
        self.assertEqual(self.reg.keys, before)
        policy.install(self.record)
        policy.verify(self.record)
        self.assertTrue(policy.owned(self.record))
        raw, kind = self.read(policy._CHROME, "ProxySettings")
        self.assertEqual(kind, self.reg.REG_SZ)
        self.assertEqual(json.loads(raw), dict(ProxyMode="fixed_servers",
                         ProxyServer="http://127.0.0.1:19222", ProxyBypassList="<-loopback>"))
        self.assertEqual(self.read(policy._OWNER, policy._TOKEN), (self.record["nonce"] + "0", self.reg.REG_SZ))
        self.signer.return_value = ""
        with self.assertRaises(lanes._Error):
            policy.verify(self.record)
        self.signer.reset_mock()
        policy.remove(self.record)
        policy.remove(self.record)
        self.signer.assert_not_called()
        self.assertEqual(self.reg.keys, before)

    def test_only_empty_keys_created_by_install_are_removed(self):
        for mask, existing in ((0, (policy._OWNER, policy._CHROME)), (1, (policy._CHROME,)),
                               (2, (policy._OWNER,)), (3, ())):
            with self.subTest(mask=mask):
                self.reg.keys.clear()
                for path in existing:
                    self.reg.CreateKeyEx(self.user, path)
                policy.install(self.record)
                self.assertEqual(self.read(policy._OWNER, policy._TOKEN),
                                 (self.record["nonce"] + str(mask), self.reg.REG_SZ))
                policy.remove(self.record)
                self.assert_no_binding()
                for path in (policy._OWNER, policy._CHROME):
                    if path in existing:
                        key = self.reg.OpenKey(self.user, path)
                        self.assertEqual(self.reg.QueryInfoKey(key)[:2], (0, 0))
                    else:
                        self.assertRaises(FileNotFoundError, self.reg.OpenKey, self.user, path)

    def test_unrelated_data_added_after_install_preserved(self):
        policy.install(self.record)
        self.write(policy._OWNER, "OtherBinding", "keep")
        child = self.reg.CreateKeyEx(self.user, policy._CHROME + r"\OtherPolicy")
        policy.remove(self.record)
        self.assert_no_binding()
        self.assertEqual(self.read(policy._OWNER, "OtherBinding"), ("keep", self.reg.REG_SZ))
        self.assertIn(child, self.reg.keys)

    def test_existing_proxy_values_and_subkeys_never_overwritten(self):
        for root in (self.user, self.machine):
            for path in (policy._CHROME, policy._CHROME + r"\Recommended"):
                for name in ("ProxySettings", "pRoXyMoDe", "ProxyServer", "ProxyPacUrl", None):
                    with self.subTest(root=root, path=path, name=name):
                        self.reg.keys.clear()
                        if name is None:
                            self.reg.CreateKeyEx(root, path + r"\PrOxYBypassList")
                        else:
                            self.write(path, name, "external", root=root)
                        before = deepcopy(self.reg.keys)
                        with self.assertRaises(lanes._Error):
                            policy.install(self.record)
                        self.assertEqual(self.reg.keys, before)

    def test_signature_filename_and_explicit_consent_required(self):
        for signer, changes in (("", {}), ("Other Publisher", {}), ("Google LLC", {"main": "other.exe"}),
                                ("Google LLC", {"chromePolicy": False}), ("Google LLC", {"chromePolicy": 1})):
            with self.subTest(signer=signer, changes=changes):
                self.signer.return_value = signer
                with self.assertRaises(lanes._Error):
                    policy.install(dict(self.record, **changes))
                self.assertFalse(self.reg.keys)
        self.record.pop("chromePolicy")
        with self.assertRaises(lanes._Error):
            policy.install(self.record)
        self.assertFalse(self.reg.keys)

    def test_foreign_or_wrong_type_owner_denies_install_verify_and_removal(self):
        nonce = self.record["nonce"]
        for token, kind in (("f" * 32 + "3", self.reg.REG_SZ), (nonce + "3", self.reg.REG_EXPAND_SZ),
                            (nonce, self.reg.REG_SZ), (nonce + "4", self.reg.REG_SZ)):
            with self.subTest(token=token, kind=kind):
                self.reg.keys.clear()
                self.write(policy._OWNER, policy._TOKEN, token, kind=kind)
                before = deepcopy(self.reg.keys)
                self.assertRaises(lanes._Error, policy.install, self.record)
                self.assertEqual(self.reg.keys, before)
                self.write(policy._CHROME, policy._NAME, policy._value(self.record))
                before = deepcopy(self.reg.keys)
                self.assertFalse(policy.owned(self.record))
                self.assertRaises(lanes._Error, policy.verify, self.record)
                policy.remove(self.record)
                self.assertEqual(self.reg.keys, before)

    def test_external_value_or_type_change_preserved_on_remove(self):
        for value, kind in (("external", self.reg.REG_SZ), (policy._value(self.record), self.reg.REG_EXPAND_SZ)):
            with self.subTest(kind=kind):
                self.reg.keys.clear()
                policy.install(self.record)
                self.write(policy._CHROME, policy._NAME, value, kind=kind)
                self.assertRaises(lanes._Error, policy.verify, self.record)
                policy.remove(self.record)
                self.assertEqual(self.read(policy._CHROME, policy._NAME), (value, kind))
                self.assertFalse(policy.owned(self.record))

    def test_machine_policy_added_later_blocks_verification(self):
        policy.install(self.record)
        self.write(policy._CHROME, "ProxyMode", "system", root=self.machine)
        self.assertRaises(lanes._Error, policy.verify, self.record)
        policy.remove(self.record)
        self.assert_no_binding()
        machine_key = self.reg.OpenKey(self.machine, policy._CHROME)
        self.assertEqual(self.reg.QueryValueEx(machine_key, "ProxyMode"), ("system", self.reg.REG_SZ))

    def test_install_rolls_back_if_policy_readback_fails(self):
        query = self.reg.QueryValueEx
        failures = []

        def fail_once(key, name):
            data = query(key, name)
            if name == policy._NAME and not failures:
                failures.append(name)
                raise PermissionError
            return data

        with patch.object(self.reg, "QueryValueEx", side_effect=fail_once):
            with self.assertRaises(PermissionError):
                policy.install(self.record)
        self.assertEqual(failures, [policy._NAME])
        self.assert_no_binding()
        for path in (policy._OWNER, policy._CHROME):
            self.assertRaises(FileNotFoundError, self.reg.OpenKey, self.user, path)

    def test_install_will_not_replace_policy_created_after_preflight(self):
        create = self.reg.CreateKeyEx

        def concurrent_write(root, path, *args, **kwargs):
            key = create(root, path, *args, **kwargs)
            if path == policy._CHROME:
                self.reg.SetValueEx(key, policy._NAME, 0, self.reg.REG_SZ, "external")
            return key

        with patch.object(self.reg, "CreateKeyEx", side_effect=concurrent_write):
            self.assertRaises(lanes._Error, policy.install, self.record)
        self.assertFalse(policy.owned(self.record))
        self.assertEqual(self.read(policy._CHROME, policy._NAME), ("external", self.reg.REG_SZ))
