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
CALIPTRA_HW_REV ?= latest
ifeq ($(CALIPTRA_HW_REV),2.1)
CALIPTRA_RTL_DIR := $(realpath $(VERILATED_DIR)../rev-2_1/caliptra-ss/third_party/caliptra-rtl)
HW_REV_DEFINES := +define+CALIPTRA_HW_REV_2_1
else
CALIPTRA_RTL_DIR := $(realpath $(VERILATED_DIR)../latest/caliptra-ss/third_party/caliptra-rtl)
HW_REV_DEFINES :=
endif

CFLAGS := -std=c++14 -fno-exceptions -fPIC
# verilated_timing.cpp uses C++20 coroutines (generated when --timing is used).
TIMING_CFLAGS := -std=c++20 -fcoroutines -fno-exceptions -fPIC
VERILATOR_MAKE_FLAGS ?= OPT_FAST="-Os"
VERILATOR_TRACE_FLAGS ?= --trace --trace-structs
VERILATOR_CFG := $(CALIPTRA_HW_REV)|$(EXTRA_VERILATOR_FLAGS)|$(VERILATOR_TRACE_FLAGS)

VERILATOR_CFLAGS = $(shell pkg-config --cflags verilator)
VERILATOR_INCLUDEDIR = $(shell pkg-config --variable=includedir verilator)
VERILATOR_CXX_OBJS = out/verilated_threads.o out/verilated.o out/verilated_vcd_c.o
VERILATOR_OBJS = $(VERILATOR_CXX_OBJS) out/verilated_timing.o

LIB_OBJS = out/caliptra_verilated.o

# Environment variables needed by caliptra_top_tb.vf
export CALIPTRA_ROOT = $(CALIPTRA_RTL_DIR)
export CALIPTRA_PRIM_ROOT = $(CALIPTRA_RTL_DIR)/src/caliptra_prim_generic
export CALIPTRA_PRIM_MODULE_PREFIX = caliptra_prim_generic
# AXI4PC is not needed for simulation, provide empty stub location
export CALIPTRA_AXI4PC_DIR = $(VERILATED_DIR)

suppress = -Wno-WIDTH -Wno-UNOPTFLAT -Wno-LITENDIAN -Wno-CMPCONST -Wno-MULTIDRIVEN -Wno-UNPACKED -Wno-UNSIGNED -Wno-REALCVT -Wno-SELRANGE -Wno-PINMISSING -Wno-TIMESCALEMOD -Wno-BLKANDNBLK

.PHONY: FORCE clean

out/libcaliptra_verilated.a: out/Vcaliptra_verilated__ALL.a out/libverilated.a $(LIB_OBJS) $(VERILATOR_OBJS)
	cp out/Vcaliptra_verilated__ALL.a out/.libcaliptra_verilated.a
	ar rs out/.libcaliptra_verilated.a $(LIB_OBJS) $(VERILATOR_OBJS)
	mv out/.libcaliptra_verilated.a out/libcaliptra_verilated.a

out/verilator_cfg.stamp: FORCE
	@mkdir -p out
	@if [ ! -f $@ ] || [ "$$(cat $@)" != '$(VERILATOR_CFG)' ]; then \
		rm -rf out/*; \
		printf '%s\n' '$(VERILATOR_CFG)' > $@; \
	fi

$(VERILATOR_CXX_OBJS): out/%.o: $(VERILATOR_INCLUDEDIR)/%.cpp out/verilator_cfg.stamp
	$(CXX) ${CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

# verilated_timing.cpp requires C++20 coroutines; override default CFLAGS.
out/verilated_timing.o: $(VERILATOR_INCLUDEDIR)/verilated_timing.cpp out/verilator_cfg.stamp
	$(CXX) ${TIMING_CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

$(LIB_OBJS): out/%.o: $(VERILATED_DIR)/%.cpp out/Vcaliptra_verilated.h
	$(CXX) -Iout ${CFLAGS} $(VERILATOR_CFLAGS) -c $< -o $@

out/caliptra_verilated.vf: $(CALIPTRA_RTL_DIR)/src/integration/config/caliptra_top_tb.vf out/verilator_cfg.stamp
	python3 -c 'import sys; lines=[l for l in open(sys.argv[1]) if not any(x in l for x in ("caliptra_top_tb_services.sv", "caliptra_top_tb_soc_bfm.sv", "caliptra_top_tb.sv", "caliptra_top_tb_axi_complex.sv"))]; open(sys.argv[2],"w").writelines(lines)' $< $@

out/Vcaliptra_verilated.h: ${VERILATED_DIR}/caliptra_verilated.sv out/caliptra_verilated.vf
	$(VERILATOR) --cc -CFLAGS "${CFLAGS}" \
	  $(VERILATOR_TRACE_FLAGS) \
	  +libext+.v+.sv +define+RV_OPENSOURCE +define+VERILATOR +define+CALIPTRA_TOP=caliptra_verilated $(HW_REV_DEFINES) \
	  --timescale 1ns/1ps \
	  --timing \
	  $(includes) \
	  -Mdir out \
	  -MMD \
	  -Wno-fatal \
	  --clk core_clk \
	  $(suppress) \
	  -f out/caliptra_verilated.vf \
	  $(VERILATED_DIR)/caliptra_verilated.sv \
	  $(EXTRA_VERILATOR_FLAGS) \
	  --top-module caliptra_verilated

out/Vcaliptra_verilated__ALL.a out/libverilated.a &: out/Vcaliptra_verilated.h
	$(MAKE) -j $(CALIPTRA_VERILATOR_JOBS) -e -C out -f Vcaliptra_verilated.mk $(VERILATOR_MAKE_FLAGS) Vcaliptra_verilated__ALL.a libverilated.a

clean:
	rm -rf out
