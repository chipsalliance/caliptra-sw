# SPDX-License-Identifier: Apache-2.0
# Copyright 2020 Western Digital Corporation or its affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

VERILATOR = verilator
VERILATED_DIR := $(dir $(realpath $(lastword $(MAKEFILE_LIST))))
CALIPTRA_RTL_DIR := $(realpath $(VERILATED_DIR)../latest/caliptra-ss/third_party/caliptra-rtl)

CFLAGS := -std=c++14 -fno-exceptions -fPIC
# verilated_timing.cpp uses C++20 coroutines (generated when --timing is used).
TIMING_CFLAGS := -std=c++20 -fcoroutines -fno-exceptions -fPIC
VERILATOR_MAKE_FLAGS = OPT_FAST="-Os"

# Set to 1 to build with VCD trace support (CPTRA_TRACE_PATH=*.vcd). This
# roughly doubles the C++ build time and raises its peak memory use.
CALIPTRA_VERILATOR_TRACE ?= 0
# Number of threads the model uses to evaluate the design.
CALIPTRA_VERILATOR_THREADS ?= 1

ifeq ($(CALIPTRA_VERILATOR_TRACE),1)
TRACE_FLAGS := --trace --trace-structs
CFLAGS += -DCALIPTRA_VERILATED_TRACE
else ifneq ($(CALIPTRA_VERILATOR_TRACE),0)
$(error CALIPTRA_VERILATOR_TRACE must be 0 or 1)
endif

# Rebuild when the settings above change.
BUILD_CONFIG := trace=$(CALIPTRA_VERILATOR_TRACE) threads=$(CALIPTRA_VERILATOR_THREADS) extra=$(EXTRA_VERILATOR_FLAGS)
BUILD_CONFIG_FILE := out/build_config
$(shell mkdir -p out && (echo '$(BUILD_CONFIG)' | cmp -s - $(BUILD_CONFIG_FILE) || echo '$(BUILD_CONFIG)' > $(BUILD_CONFIG_FILE)))

VERILATOR_CFLAGS = $(shell pkg-config --cflags verilator)
VERILATOR_INCLUDEDIR = $(shell pkg-config --variable=includedir verilator)
VERILATOR_OBJS = out/verilated_threads.o out/verilated.o out/verilated_vcd_c.o out/verilated_timing.o

LIB_OBJS = out/caliptra_verilated.o

# Environment variables needed by caliptra_top_tb.vf
export CALIPTRA_ROOT = $(CALIPTRA_RTL_DIR)
export CALIPTRA_PRIM_ROOT = $(CALIPTRA_RTL_DIR)/src/caliptra_prim_generic
export CALIPTRA_PRIM_MODULE_PREFIX = caliptra_prim_generic
# AXI4PC is not needed for simulation, provide empty stub location
export CALIPTRA_AXI4PC_DIR = $(VERILATED_DIR)

suppress = -Wno-WIDTH -Wno-UNOPTFLAT -Wno-LITENDIAN -Wno-CMPCONST -Wno-MULTIDRIVEN -Wno-UNPACKED -Wno-UNSIGNED -Wno-REALCVT -Wno-SELRANGE -Wno-PINMISSING -Wno-TIMESCALEMOD -Wno-BLKANDNBLK

out/libcaliptra_verilated.a: out/Vcaliptra_verilated__ALL.a out/libverilated.a $(LIB_OBJS) $(VERILATOR_OBJS)
	cp out/Vcaliptra_verilated__ALL.a out/.libcaliptra_verilated.a
	ar rs out/.libcaliptra_verilated.a $(LIB_OBJS) $(VERILATOR_OBJS)
	mv out/.libcaliptra_verilated.a out/libcaliptra_verilated.a

out:
	mkdir -p out

$(VERILATOR_OBJS): out/%.o: $(VERILATOR_INCLUDEDIR)/%.cpp
	$(CXX) ${CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

# verilated_timing.cpp requires C++20 coroutines; override default CFLAGS.
out/verilated_timing.o: $(VERILATOR_INCLUDEDIR)/verilated_timing.cpp
	$(CXX) ${TIMING_CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

$(LIB_OBJS): out/%.o: $(VERILATED_DIR)/%.cpp out/Vcaliptra_verilated.h $(BUILD_CONFIG_FILE)
	$(CXX) -Iout ${CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

out/Vcaliptra_verilated.h: ${VERILATED_DIR}/caliptra_verilated.sv $(BUILD_CONFIG_FILE) out
	$(VERILATOR) --cc -CFLAGS "${CFLAGS}" \
	  $(TRACE_FLAGS) \
	  --threads $(CALIPTRA_VERILATOR_THREADS) \
	  +libext+.v+.sv +define+RV_OPENSOURCE +define+VERILATOR +define+CALIPTRA_TOP=caliptra_verilated \
	  --timescale 1ns/1ps \
	  --timing \
	  $(includes) \
	  -Mdir out \
	  -MMD \
	  -Wno-fatal \
	  --clk core_clk \
	  $(suppress) \
	  -f $(CALIPTRA_RTL_DIR)/src/integration/config/caliptra_top_tb.vf \
	  $(VERILATED_DIR)/caliptra_verilated.sv \
	  $(EXTRA_VERILATOR_FLAGS) \
	  --top-module caliptra_verilated

out/Vcaliptra_verilated__ALL.a out/libverilated.a &: out/Vcaliptra_verilated.h
	$(MAKE) -j $(CALIPTRA_VERILATOR_JOBS) -e -C out -f Vcaliptra_verilated.mk $(VERILATOR_MAKE_FLAGS) Vcaliptra_verilated__ALL.a libverilated.a

clean:
	rm -rf out
