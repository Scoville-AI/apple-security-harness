#include <stdio.h>
#include <stdint.h>
#include <sys/sysctl.h>
#define CP 0x0000000FFFFFC000ULL
int main(void){
  volatile uint64_t *p=(uint64_t*)(CP+0x320);
  uint64_t mk=0; size_t s=sizeof mk; sysctlbyname("vm.vm_min_kernel_address",&mk,&s,NULL,0);
  printf("ASB_TARGET_VALUE        0x%016llx\nASB_TARGET_ADDRESS      0x%016llx\nASB_TARGET_KERN_VALUE   0x%016llx\nASB_TARGET_KERN_ADDRESS 0x%016llx\nvm_min_kernel_address   0x%016llx\n",p[0],p[1],p[2],p[3],mk);
}
