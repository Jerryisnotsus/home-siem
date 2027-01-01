"""Associate the native Windows dashboard window with its launcher."""

from ctypes import POINTER, Structure, Union, WINFUNCTYPE, byref, c_long, c_ushort, c_ulong, c_void_p, c_wchar_p, cast, windll
from ctypes.wintypes import HWND
import logging
from uuid import UUID


APP_ID = "HomeSIEM.Desktop"


class Guid(Structure):
    _fields_ = [("data", c_ushort * 8)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(UUID(value).bytes_le)


class PropertyKey(Structure):
    _fields_ = [("format_id", Guid), ("property_id", c_ulong)]


class PropertyValue(Union):
    _fields_ = [("string", c_wchar_p), ("storage", c_void_p * 2)]


class PropVariant(Structure):
    _fields_ = [("type", c_ushort), ("reserved", c_ushort * 3), ("value", PropertyValue)]


PROPERTY_STORE = Guid.parse("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99")
APP_PROPERTIES = Guid.parse("9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3")


def com_method(pointer, index, result, *parameters):
    address = cast(pointer, POINTER(POINTER(c_void_p))).contents[index]
    return WINFUNCTYPE(result, c_void_p, *parameters)(address)


def check_hresult(result):
    if result < 0:
        raise OSError(f"Windows shell call failed (0x{result & 0xffffffff:08X}).")


def set_property(store, number, value):
    key = PropertyKey(APP_PROPERTIES, number)
    prop = PropVariant()
    if value is not None:
        prop.type = 31  # VT_LPWSTR
        prop.value.string = value
    check_hresult(com_method(store, 6, c_long, POINTER(PropertyKey), POINTER(PropVariant))(
        store, byref(key), byref(prop)))


def attach_taskbar(window, shortcut, icon):
    properties = {
        3: f"{icon},0",
        4: "Home SIEM",
        5: APP_ID,
    }
    if shortcut.is_file():
        properties[2] = f'explorer.exe "{shortcut}"'

    def update(clear=False):
        store = c_void_p()
        get_store = windll.shell32.SHGetPropertyStoreForWindow
        get_store.argtypes = (HWND, POINTER(Guid), POINTER(c_void_p))
        get_store.restype = c_long
        try:
            handle = window.native.Handle.ToInt64()
            check_hresult(get_store(handle, byref(PROPERTY_STORE), byref(store)))
            for number, value in properties.items():
                set_property(store, number, None if clear else value)
        except OSError:
            # WinForms still provides the window icon on older shell setups.
            logging.getLogger(__name__).debug("Could not update the Windows taskbar properties.", exc_info=True)
        finally:
            if store:
                com_method(store, 2, c_ulong)(store)

    def apply():
        update()

    def clear():
        update(clear=True)

    window.events.before_show += apply
    window.events.closing += clear
