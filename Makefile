# Quantum Defense Kernel (QDK) - Makefile
# Ultra-secure defensive kernel module build system
# Copyright (c) Quantum Defense Systems

# Kernel module information
MODULE_NAME := qdk
VERSION := 1.0.0

# Kernel build directory
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

# Module object files
obj-m += $(MODULE_NAME).o

# Core module components
$(MODULE_NAME)-objs := kernel_module/qdk_core.o \
                      kernel_module/syscall_filter.o \
                      kernel_module/hw_validator.o \
                      rbac_engine/rbac_core.o \
                      db_guardian/db_filter.o \
                      quantum_crypto/qcrypto.o

# Compiler flags for security hardening
EXTRA_CFLAGS += -Wall -Wextra -Werror
EXTRA_CFLAGS += -fstack-protector-strong
EXTRA_CFLAGS += -fno-strict-aliasing
EXTRA_CFLAGS += -fno-delete-null-pointer-checks
EXTRA_CFLAGS += -fwrapv
EXTRA_CFLAGS += -fno-common
EXTRA_CFLAGS += -Wformat -Wformat-security
EXTRA_CFLAGS += -Wno-unused-function
EXTRA_CFLAGS += -DQDK_VERSION=\"$(VERSION)\"

# Security hardening flags
EXTRA_CFLAGS += -D_FORTIFY_SOURCE=2
EXTRA_CFLAGS += -DQDK_SECURITY_HARDENED=1

# Debug flags (remove for production)
ifdef DEBUG
    EXTRA_CFLAGS += -DDEBUG -g -O1
    EXTRA_CFLAGS += -DQDK_DEBUG_ENABLED=1
else
    EXTRA_CFLAGS += -O2
endif

# Architecture specific flags
ifeq ($(shell uname -m),x86_64)
    EXTRA_CFLAGS += -mcmodel=kernel
    EXTRA_CFLAGS += -mno-red-zone
    EXTRA_CFLAGS += -DQDK_ARCH_X86_64=1
endif

# Default target
all: modules

# Build kernel modules
modules:
	@echo "Building Quantum Defense Kernel v$(VERSION)..."
	@echo "Kernel build directory: $(KDIR)"
	@echo "Security hardening: ENABLED"
	$(MAKE) -C $(KDIR) M=$(PWD) modules

# Clean build artifacts
clean:
	@echo "Cleaning QDK build artifacts..."
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	@find . -name "*.o" -delete
	@find . -name "*.ko" -delete
	@find . -name "*.mod" -delete
	@find . -name "*.mod.c" -delete
	@find . -name "*.mod.o" -delete
	@find . -name "*.symvers" -delete
	@find . -name "modules.order" -delete
	@find . -name ".*.cmd" -delete
	@find . -name ".tmp_versions" -type d -exec rm -rf {} + 2>/dev/null || true

# Install module (requires root privileges)
install: modules
	@echo "Installing QDK kernel module..."
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: Installation requires root privileges"; \
		echo "Usage: sudo make install"; \
		exit 1; \
	fi
	@mkdir -p /lib/modules/$$(uname -r)/extra/qdk/
	@cp $(MODULE_NAME).ko /lib/modules/$$(uname -r)/extra/qdk/
	@depmod -a
	@echo "QDK module installed to /lib/modules/$$(uname -r)/extra/qdk/"
	@echo ""
	@echo "To load the module:"
	@echo "  sudo modprobe $(MODULE_NAME)"
	@echo ""
	@echo "To unload the module:"
	@echo "  sudo modprobe -r $(MODULE_NAME)"

# Uninstall module
uninstall:
	@echo "Uninstalling QDK kernel module..."
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: Uninstallation requires root privileges"; \
		echo "Usage: sudo make uninstall"; \
		exit 1; \
	fi
	@modprobe -r $(MODULE_NAME) 2>/dev/null || true
	@rm -f /lib/modules/$$(uname -r)/extra/qdk/$(MODULE_NAME).ko
	@rmdir /lib/modules/$$(uname -r)/extra/qdk/ 2>/dev/null || true
	@depmod -a
	@echo "QDK module uninstalled"

# Load module with security parameters
load: modules
	@echo "Loading QDK kernel module..."
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: Loading module requires root privileges"; \
		echo "Usage: sudo make load"; \
		exit 1; \
	fi
	@if lsmod | grep -q "^$(MODULE_NAME)"; then \
		echo "QDK module already loaded, reloading..."; \
		rmmod $(MODULE_NAME); \
	fi
	@insmod $(MODULE_NAME).ko
	@echo "QDK module loaded successfully"
	@echo "Check status: cat /proc/qdk_status"
	@echo "Check RBAC: cat /proc/qdk_rbac"
	@echo "Check DB Guardian: cat /proc/qdk_db_guardian"

# Unload module
unload:
	@echo "Unloading QDK kernel module..."
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: Unloading module requires root privileges"; \
		echo "Usage: sudo make unload"; \
		exit 1; \
	fi
	@if lsmod | grep -q "^$(MODULE_NAME)"; then \
		rmmod $(MODULE_NAME); \
		echo "QDK module unloaded"; \
	else \
		echo "QDK module not loaded"; \
	fi

# Show module information
info:
	@echo "Quantum Defense Kernel (QDK) Build Information"
	@echo "=============================================="
	@echo "Version: $(VERSION)"
	@echo "Module name: $(MODULE_NAME)"
	@echo "Kernel build dir: $(KDIR)"
	@echo "Current kernel: $$(uname -r)"
	@echo "Architecture: $$(uname -m)"
	@echo "Build directory: $(PWD)"
	@echo ""
	@echo "Components:"
	@echo "  - Core security module"
	@echo "  - System call filter"
	@echo "  - Hardware validator"
	@echo "  - RBAC engine"
	@echo "  - Database guardian"
	@echo "  - Quantum cryptography"
	@echo ""
	@echo "Security Features:"
	@echo "  - Stack protection: ENABLED"
	@echo "  - Format security: ENABLED"
	@echo "  - Fortify source: ENABLED"
	@echo "  - Null pointer checks: ENABLED"

# Check module status
status:
	@echo "QDK Module Status:"
	@echo "=================="
	@if lsmod | grep -q "^$(MODULE_NAME)"; then \
		echo "Status: LOADED"; \
		echo "Module info:"; \
		modinfo $(MODULE_NAME); \
		echo ""; \
		echo "Runtime status:"; \
		[ -f /proc/qdk_status ] && cat /proc/qdk_status || echo "Status file not available"; \
	else \
		echo "Status: NOT LOADED"; \
	fi

# Development helpers
dev-build: clean modules
	@echo "Development build completed"

dev-test: dev-build load
	@echo "QDK loaded for testing"
	@echo "Monitor with: dmesg | tail -f | grep QDK"

# Security validation
security-check:
	@echo "Running security checks on QDK..."
	@echo "Checking for hardening flags..."
	@grep -q "fstack-protector" Makefile && echo "✓ Stack protection enabled" || echo "✗ Stack protection missing"
	@grep -q "FORTIFY_SOURCE" Makefile && echo "✓ Source fortification enabled" || echo "✗ Source fortification missing"
	@grep -q "format-security" Makefile && echo "✓ Format security enabled" || echo "✗ Format security missing"
	@echo ""
	@echo "Checking for dangerous functions..."
	@! grep -r "strcpy\|strcat\|sprintf\|gets" kernel_module/ rbac_engine/ db_guardian/ quantum_crypto/ && \
		echo "✓ No dangerous string functions found" || \
		echo "⚠ Dangerous string functions detected"
	@echo ""
	@echo "Security validation completed"

# Code quality check
quality-check:
	@echo "Running code quality checks..."
	@echo "Checking for TODO/FIXME comments..."
	@grep -rn "TODO\|FIXME\|XXX\|HACK" . --include="*.c" --include="*.h" || echo "No issues found"
	@echo ""
	@echo "Checking for debug prints..."
	@grep -rn "printk.*KERN_DEBUG" . --include="*.c" || echo "No debug prints found"

# Documentation generation
docs:
	@echo "Generating QDK documentation..."
	@mkdir -p docs/
	@echo "# Quantum Defense Kernel (QDK) Documentation" > docs/README.md
	@echo "" >> docs/README.md
	@echo "## Module Information" >> docs/README.md
	@echo "- Version: $(VERSION)" >> docs/README.md
	@echo "- Build date: $$(date)" >> docs/README.md
	@echo "- Kernel version: $$(uname -r)" >> docs/README.md
	@echo "" >> docs/README.md
	@echo "## Components" >> docs/README.md
	@echo "- Core security module (qdk_core.c)" >> docs/README.md
	@echo "- System call filter (syscall_filter.c)" >> docs/README.md
	@echo "- Hardware validator (hw_validator.c)" >> docs/README.md
	@echo "- RBAC engine (rbac_core.c)" >> docs/README.md
	@echo "- Database guardian (db_filter.c)" >> docs/README.md
	@echo "- Quantum cryptography (qcrypto.c)" >> docs/README.md
	@echo "Documentation generated in docs/"

# Help target
help:
	@echo "Quantum Defense Kernel (QDK) Build System"
	@echo "=========================================="
	@echo ""
	@echo "Available targets:"
	@echo "  all          - Build all modules (default)"
	@echo "  modules      - Build kernel modules"
	@echo "  clean        - Clean build artifacts"
	@echo "  install      - Install module (requires root)"
	@echo "  uninstall    - Uninstall module (requires root)"
	@echo "  load         - Load module (requires root)"
	@echo "  unload       - Unload module (requires root)"
	@echo "  status       - Show module status"
	@echo "  info         - Show build information"
	@echo "  dev-build    - Clean development build"
	@echo "  dev-test     - Build and load for testing"
	@echo "  security-check - Run security validation"
	@echo "  quality-check  - Run code quality checks"
	@echo "  docs         - Generate documentation"
	@echo "  help         - Show this help message"
	@echo ""
	@echo "Debug build:"
	@echo "  make DEBUG=1 modules"
	@echo ""
	@echo "Quick start:"
	@echo "  1. make clean && make"
	@echo "  2. sudo make install"
	@echo "  3. sudo modprobe qdk"
	@echo "  4. cat /proc/qdk_status"

# Phony targets
.PHONY: all modules clean install uninstall load unload info status dev-build dev-test security-check quality-check docs help

# Default target
.DEFAULT_GOAL := all