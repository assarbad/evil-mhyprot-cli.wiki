The `mhyprot` is an anti-cheat kernel mode driver used in [`Genshin Impact`](https://genshin.mihoyo.com/ja).  
The driver has vulnerable `IOCTL` commands that allows us to execute improperly from ring-3 (usermode),  
without privileges that usually needed to be granted by OS system.

![](https://github.com/kkent030315/evil-mhyprot-cli/raw/main/mhyprot.png)

# Usermode Module

Driver's device handle is opened by the game process `GenshinImpact.exe`.

![IMAGE](https://github.com/kkent030315/evil-mhyprot-cli/raw/main/images/image15.png)