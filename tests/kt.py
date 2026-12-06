"""ctypes helper: the library's ints are 64-bit, so every integer must be passed as c_long
(ctypes' default c_int leaves garbage in the upper half of stack-passed arguments)."""
import ctypes
class Lib:
    def __init__(self, path): self.lib = ctypes.CDLL(path)
    def __getattr__(self, name):
        f = getattr(self.lib, name); f.restype = ctypes.c_long
        def call(*args):
            conv = []
            for a in args:
                if a is None: conv.append(ctypes.c_void_p(None))
                elif isinstance(a, bool): conv.append(ctypes.c_long(int(a)))
                elif isinstance(a, int): conv.append(ctypes.c_long(a))
                elif isinstance(a, (bytes,)): conv.append(ctypes.c_char_p(a))
                elif isinstance(a, bytearray): conv.append(ctypes.cast((ctypes.c_char * len(a)).from_buffer(a), ctypes.c_void_p))
                else: conv.append(ctypes.cast(a, ctypes.c_void_p))
            return f(*conv)
        return call
def buf(n): return ctypes.create_string_buffer(max(n, 1))
