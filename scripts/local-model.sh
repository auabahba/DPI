#!/bin/sh
# The reference local model for `dpi check --model-cmd`: llama.cpp's
# `llama-cli` with a small instruct GGUF.
#
#   DPI_MODEL=$HOME/models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
#     dpi check --model-cmd 'sh scripts/local-model.sh' --model-timeout 120
#
# `dpi` writes the prompt on stdin and reads the answer from stdout; this
# script contains no network code and the model never leaves the machine.
# Flag names drift between llama.cpp builds, so `llama-cli --help` is the
# authority: `-st` is one turn, `-p` supplies the prompt as an argument
# (llama-cli cannot read it from stdin), `--temp 0` makes it greedy.
set -eu
model=${DPI_MODEL:?set DPI_MODEL to a GGUF instruct model}
llama=${LLAMA_CLI:-llama-cli}
prompt=$(cat)
exec "$llama" -m "$model" -st --temp 0 -n 256 --no-display-prompt -p "$prompt"
