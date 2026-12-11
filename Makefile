obj-m += fsdkmod.o
fsdkmod-y := fsdkmod_main.o plt.o
ccflags-y += -Wno-unused-function
