"""SpeexDSP acoustic echo cancellation on 20 ms mono PCM blocks."""
import ctypes
from ctypes.util import find_library
from pathlib import Path
import sys

import numpy as np


class AcousticEcho:
    """Thin ctypes wrapper around the SpeexDSP echo canceller.

    One instance holds native state for one call; close() must be called to free it.
    """
    def __init__(self, sample_rate, block_size):
        """Load SpeexDSP (bundled copy first, then the system one) and create the echo
        state.

        block_size is the number of samples per process() call. Raises RuntimeError when
        the library is missing or refuses the sample rate.
        """
        bundled = Path(getattr(sys, '_MEIPASS', Path(sys.executable).parent))
        names = ('speexdsp.dll', 'libspeexdsp.dll', 'libspeexdsp.so.1')
        path = next((str(bundled / name) for name in names if (bundled / name).is_file()), None)
        library = path or find_library('speexdsp')
        if not library:
            raise RuntimeError('Brak biblioteki SpeexDSP do eliminacji echa.')
        self.lib = ctypes.CDLL(library)
        lib = self.lib
        pcm = np.ctypeslib.ndpointer(dtype=np.int16, flags='C_CONTIGUOUS')
        lib.speex_echo_state_init.argtypes = [ctypes.c_int, ctypes.c_int]
        lib.speex_echo_state_init.restype = ctypes.c_void_p
        lib.speex_echo_state_destroy.argtypes = [ctypes.c_void_p]
        lib.speex_echo_state_destroy.restype = None
        lib.speex_echo_ctl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        lib.speex_echo_ctl.restype = ctypes.c_int
        lib.speex_echo_cancellation.argtypes = [ctypes.c_void_p, pcm, pcm, pcm]
        lib.speex_echo_cancellation.restype = None
        # The echo tail (filter length) covers a quarter of a second of audio.
        self.state = lib.speex_echo_state_init(block_size, sample_rate // 4)
        if not self.state:
            raise RuntimeError('Nie można uruchomić eliminacji echa.')
        # Request 24 is SPEEX_ECHO_SET_SAMPLING_RATE.
        if lib.speex_echo_ctl(self.state, 24, ctypes.byref(ctypes.c_int(sample_rate))):
            self.close()
            raise RuntimeError('Nie można ustawić częstotliwości próbkowania SpeexDSP.')

    def process(self, microphone, playback):
        """Return the microphone block with the echo of the playback block removed.

        Both arguments are int16 blocks of exactly block_size samples.
        """
        result = np.empty_like(microphone)
        self.lib.speex_echo_cancellation(self.state, microphone, playback, result)
        return result

    def close(self):
        """Free the native echo state; safe to call more than once."""
        if self.state:
            self.lib.speex_echo_state_destroy(self.state)
            self.state = None
