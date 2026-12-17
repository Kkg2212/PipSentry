"""Desktop Windows Hello via the Windows 11 IUserConsentVerifierInterop API."""

import ctypes as ct
import time
from contextlib import ExitStack
from uuid import UUID


def verify(reason: str) -> bool:
    # WinRT desktop verification needs a window owner and an MTA for polling.
    # Only pass a fixed prompt. The OS chooses the enrolled PIN or biometric.
    runtime = ct.OleDLL("combase")
    runtime.RoUninitialize.restype = None
    kernel = ct.WinDLL("kernel32")
    kernel.GetConsoleWindow.restype = ct.c_void_p
    owner = kernel.GetConsoleWindow()
    if not owner:
        return False

    with ExitStack() as cleanup:
        runtime.RoInitialize(1)  # RO_INIT_MULTITHREADED
        cleanup.callback(runtime.RoUninitialize)

        def hstring(value):
            handle = ct.c_void_p()
            runtime.WindowsCreateString(value, len(value), ct.byref(handle))
            cleanup.callback(runtime.WindowsDeleteString, handle)
            return handle

        def method(pointer, slot, *args, result=ct.HRESULT):
            # COM vtable offsets follow IUnknown (0-2) and IInspectable (3-5).
            table = ct.cast(pointer, ct.POINTER(ct.POINTER(ct.c_void_p))).contents
            return ct.WINFUNCTYPE(result, ct.c_void_p, *args)(table[slot])

        def interface(call, *args):
            pointer = ct.c_void_p()
            call(*args, ct.byref(pointer))
            if not pointer:
                raise OSError("Windows Hello unavailable")
            cleanup.callback(method(pointer, 2, result=ct.c_ulong), pointer)
            return pointer

        # Windows SDK UserConsentVerifierInterop.h and Windows.Security.Credentials.UI.h
        factory = interface(
            runtime.RoGetActivationFactory,
            hstring("Windows.Security.Credentials.UI.UserConsentVerifier"),
            UUID("39e050c3-4e74-441a-8dc0-b81104df949c").bytes_le,
        )
        request = method(factory, 6, ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_void_p)
        operation = interface(
            request,
            factory,
            owner,
            hstring(reason),
            UUID("fd596ffd-2318-558f-9dbe-d21df43764a5").bytes_le,
        )
        # QueryInterface(IAsyncInfo) for Status and Cancel.
        info = interface(
            method(operation, 0, ct.c_void_p, ct.c_void_p),
            operation,
            UUID("00000036-0000-0000-c000-000000000046").bytes_le,
        )
        get_status = method(info, 7, ct.c_void_p)
        status = ct.c_int(-1)
        deadline = time.monotonic() + 90
        try:
            while time.monotonic() < deadline:
                get_status(info, ct.byref(status))
                if status.value != 0:
                    break
                time.sleep(0.1)
        finally:
            if status.value == 0:
                method(info, 9)(info)
        if status.value != 1:  # AsyncStatus.Completed
            return False
        result = ct.c_int(-1)
        method(operation, 8, ct.c_void_p)(operation, ct.byref(result))
        return result.value == 0  # UserConsentVerificationResult.Verified
