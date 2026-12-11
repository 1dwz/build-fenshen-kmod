obj-m += memhelper.o
memhelper-y := memhelper_main.o plt.o
ccflags-y += -Wno-unused-function
