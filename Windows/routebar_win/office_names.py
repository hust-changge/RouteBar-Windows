"""Exact executable names shared by proxy rules and application pickers."""
EXECUTABLES = ("CorpLink.exe", "corplink-service.exe", "CorpLinkService.exe",
               "corplink-uc.exe", "corplink-wsc.exe")
BLOCKED = frozenset(name.casefold() for name in EXECUTABLES)
