#include <iostream>
#include <windows.h>
#include <cstring>

// ---- 写死的核心数据 ----
constexpr DWORD  TARGET_RVA    = 0x2DEC;
constexpr BYTE   ORIG_BYTES[5] = { 0xB8, 0x01, 0x00, 0x00, 0x00 }; // mov eax, 1
constexpr BYTE   PATCH_BYTES[5] = { 0xB8, 0x00, 0x00, 0x00, 0x00 }; // mov eax, 0

// 手动解析 PE，把 RVA 转换为文件偏移
BOOL RvaToFileOffset(HANDLE hFile, DWORD rva, DWORD& fileOffset)
{
    BYTE  dosBuf[sizeof(IMAGE_DOS_HEADER)];
    DWORD read;

    SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
    if (!ReadFile(hFile, dosBuf, sizeof(dosBuf), &read, NULL) || read != sizeof(dosBuf)) return FALSE;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)dosBuf;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;

    DWORD e_lfanew = pDos->e_lfanew;

    BYTE  ntBuf[FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) + sizeof(IMAGE_OPTIONAL_HEADER64)];
    SetFilePointer(hFile, e_lfanew, NULL, FILE_BEGIN);
    if (!ReadFile(hFile, ntBuf, sizeof(ntBuf), &read, NULL) || read < 24) return FALSE;

    PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)ntBuf;
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    WORD numSections   = pNt->FileHeader.NumberOfSections;
    DWORD sectTableOff = e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) + pNt->FileHeader.SizeOfOptionalHeader;

    size_t sectSize = sizeof(IMAGE_SECTION_HEADER) * numSections;
    PIMAGE_SECTION_HEADER pSects = (PIMAGE_SECTION_HEADER)malloc(sectSize);
    if (!pSects) return FALSE;
    SetFilePointer(hFile, sectTableOff, NULL, FILE_BEGIN);
    if (!ReadFile(hFile, pSects, (DWORD)sectSize, &read, NULL) || read != sectSize) {
        free(pSects);
        return FALSE;
    }

    BOOL found = FALSE;
    for (WORD i = 0; i < numSections; ++i) {
        DWORD vaStart = pSects[i].VirtualAddress;
        DWORD vaEnd   = vaStart + pSects[i].Misc.VirtualSize;
        if (rva >= vaStart && rva < vaEnd) {
            fileOffset = rva - vaStart + pSects[i].PointerToRawData;
            found = TRUE;
            break;
        }
    }
    free(pSects);
    return found;
}

static void PrintHelp(const char* progName)
{
    std::cout << "Setupcompat_Patcher——自动修补setupcompat.dll以解除Windows降级限制" << std::endl;
    std::cout << std::endl;
    std::cout << "用法：" << progName << " [file] [/?]" << std::endl;
    std::cout << std::endl;
    std::cout << "  [file]"             << "指定要修补的 EXE 或 DLL 文件。" << std::endl;
    std::cout << std::endl;
    std::cout << "  /?    "             << "显示帮助信息。" << std::endl;
    std::cout << std::endl;
    std::cout << "当前内置修补参数:" << std::endl;
    std::cout << "  目标 RVA       : 0x2DEC" << std::endl;
    std::cout << "  原始特征码     : B8 01 00 00 00  (mov eax, 1)" << std::endl;
    std::cout << "  修补后字节     : B8 00 00 00 00  (mov eax, 0)" << std::endl;
}

static bool IsHelpArg(const char* a)
{
    if (!a) return false;
    return (_stricmp(a, "--help") == 0) ||
           (_stricmp(a, "-help")  == 0) ||
           (_stricmp(a, "/help")  == 0) ||
           (strcmp(a,  "/?")      == 0) ||
           (strcmp(a,  "-?")      == 0);
}

// 从完整路径中提取纯文件名（去掉目录）
static const char* GetFileNameFromPath(const char* path)
{
    if (!path) return "";
    const char* p1 = strrchr(path, '\\');
    const char* p2 = strrchr(path, '/');
    const char* p  = (p1 > p2) ? p1 : p2;
    return p ? (p + 1) : path;
}

int main(int argc, char* argv[])
{
    const char* selfName = GetFileNameFromPath(argv[0]);

    // 无参数 → 提示缺少参数
    if (argc < 2) {
        std::cerr << "缺少参数 - 请指定要修补的 PE 文件。" << std::endl;
        std::cerr << "键入 \"" << selfName << " /?\" 查看用法。" << std::endl;
        return 1;
    }

    // 帮助参数 → 显示帮助
    if (IsHelpArg(argv[1])) {
        PrintHelp(selfName);
        return 0;
    }

    const char* srcPath = argv[1];
    const char* srcName = GetFileNameFromPath(srcPath);

    // --- 1. 创建 .bak 备份 ---
    char bakPath[MAX_PATH];
    char bakName[MAX_PATH];
    if (strcpy_s(bakPath, srcPath) != 0 || strcat_s(bakPath, ".bak") != 0) {
        std::cerr << "路径过长，无法创建备份文件名。" << std::endl;
        return 2;
    }
    if (strcpy_s(bakName, srcName) != 0 || strcat_s(bakName, ".bak") != 0) {
        strcpy_s(bakName, bakPath); // 兜底
    }
    if (!CopyFileA(srcPath, bakPath, FALSE)) {
        std::cerr << "创建备份失败 (错误码: " << GetLastError() << ")" << std::endl;
        return 3;
    }
    std::cout << "已创建备份: " << bakName << std::endl;

    // --- 2. 以读写方式打开目标文件 ---
    HANDLE hFile = CreateFileA(srcPath,
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        std::cerr << "打开文件失败 (错误码: " << GetLastError() << ")" << std::endl;
        return 4;
    }

    // --- 3. RVA -> 文件偏移 ---
    DWORD fileOffset = 0;
    if (!RvaToFileOffset(hFile, TARGET_RVA, fileOffset)) {
        std::cerr << "RVA 转换失败：文件可能不是合法 PE，或 RVA 不在任何节中。" << std::endl;
        CloseHandle(hFile);
        return 5;
    }
    std::cout << std::hex;
    std::cout << "RVA 0x" << TARGET_RVA << " -> 文件偏移 0x" << fileOffset << std::endl;
    std::cout << std::dec;

    // --- 4. 校验并修补 ---
    BYTE  curBytes[5];
    DWORD read;
    SetFilePointer(hFile, (LONG)fileOffset, NULL, FILE_BEGIN);
    if (!ReadFile(hFile, curBytes, sizeof(curBytes), &read, NULL) || read != sizeof(curBytes)) {
        std::cerr << "读取目标字节失败 (错误码: " << GetLastError() << ")" << std::endl;
        CloseHandle(hFile);
        return 6;
    }

    if (memcmp(curBytes, ORIG_BYTES, 5) == 0) {
        DWORD written;
        SetFilePointer(hFile, (LONG)fileOffset, NULL, FILE_BEGIN);
        if (!WriteFile(hFile, PATCH_BYTES, 5, &written, NULL) || written != 5) {
            std::cerr << "写入补丁失败 (错误码: " << GetLastError() << ")" << std::endl;
            CloseHandle(hFile);
            return 7;
        }
        std::cout << "修补成功：B8 01 00 00 00  ->  B8 00 00 00 00" << std::endl;
    }
    else {
        std::cout << std::hex;
        std::cerr << "目标字节不符，拒绝修补。实际字节: "
                  << (int)curBytes[0] << " " << (int)curBytes[1] << " "
                  << (int)curBytes[2] << " " << (int)curBytes[3] << " " << (int)curBytes[4] << std::endl;
        std::cout << std::dec;
        CloseHandle(hFile);
        return 8;
    }

    CloseHandle(hFile);
    return 0;
}