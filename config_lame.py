# config_lame.py

# =====================================================
# CVE configuration: change this section for each CVE
# (RETRO_* env vars allow per-run overrides without editing this file)
# =====================================================
import os
CVE_ID = os.environ.get("RETRO_CVE", "CVE-2015-9101")
INPUT_FILE = os.environ.get("RETRO_INPUT", "in/lame/CVE-2015-9101")
OUTPUT_FILE = os.environ.get("RETRO_OUTPUT", "/dev/null")
# Program arguments template: {program_path}, {input_file}, {output_file}
COMMAND_FORMAT = os.environ.get(
    "RETRO_COMMAND_FORMAT",
    "{program_path}  -f -V 9 {input_file} {output_file}")

COMPILE_COMMANDS = {
    "reference": {
        "pre_build": [
            "make clean || true",
            "bash -c 'CFLAGS=\"-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -O0\" LDFLAGS=\"-fsanitize=address -ldl -lm\" ./configure --disable-shared --enable-static'",
            "make"
        ],
        "compile_flags": {
            "CFLAGS": "-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -O0",
            "CXXFLAGS": "-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -fpermissive -O0",
            "LDFLAGS": "-fsanitize=address -ldl -lm"
        }
    },
    "target": {
        "pre_build": [
            "make clean || true",
            "bash -c 'CFLAGS=\"-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -O0\" LDFLAGS=\"-fsanitize=address -ldl -lm\" ./configure --disable-shared --enable-static'",
            "make"
        ],
        "compile_flags": {
            "CFLAGS": "-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -O0",
            "CXXFLAGS": "-finstrument-functions -g -fsanitize=address -fno-omit-frame-pointer -Wno-error -fpermissive -O0",
            "LDFLAGS": "-fsanitize=address -ldl -lm"
        }
    }
}

EXECUTION_CONFIG = {
    "program_name": "lame",
    "timeout": 120,
    "exec_subdir": "/frontend",
    "command_format": COMMAND_FORMAT,
    "build_dir_pattern": "/frontend/"
}

ANALYSIS_CONFIG = {
    "max_test_bytes": 64,
    "crash_detection_keywords": [
        "division by zero",
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "SEGV",
        "use-after-free",
        "lame",
        "mp3",
        "buffer overflow",
        "Assertion failure",
        "segmentation fault",
        "core dumped",
        "Floating point exception",
        "Aborted",
        "AddressSanitizer",
        "ERROR"
    ],
    "separate_build_and_run": True
}
