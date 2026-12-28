CC = clang
BPFTOOL = bpftool
BPF_DIR = bpf
BUILD_DIR = build

BPF_SRC = $(BPF_DIR)/lb.bpf.c
BPF_HEADER = $(BPF_DIR)/vmlinux.h
BPF_OBJ = $(BPF_DIR)/lb.o
BIN = $(BUILD_DIR)/lugo

BPF_ARCH = x86

all : build

# rules
$(BPF_HEADER):
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(BPF_HEADER)

$(BPF_OBJ): $(BPF_SRC) $(BPF_HEADER) 
	$(CC) -O2 -g -target bpf -mcpu=v3 -D__TARGET_ARCH_$(BPF_ARCH) -I$(BPF_DIR) -c $(BPF_SRC) -o $(BPF_OBJ)

build: $(BPF_OBJ)
	mkdir -p $(BUILD_DIR)
	go build -o $(BIN)

clean: 
	rm -f $(BPF_OBJ) $(BPF_HEADER) $(BIN)

help:
	@echo "Lugo? More like Lego!!"
	@echo "======================"
	@echo ""
	@echo "figure it out lmao"

.PHONY: all build clean help

