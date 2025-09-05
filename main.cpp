#include <Windows.h>
#include <TlHelp32.h>

#include <iostream>
#include <string>
#include <vector>

#define OK (0)
#define BAD_INPUT_CODE (1)
#define NO_TARGET_PROCESS (2)
#define BAD_TARGET_PROCESS (3)
#define KERNEL32_ERR (4)
#define THREAD_ERR (5)

bool fileExists(const std::string& filepath)
{
	WIN32_FIND_DATAA fd = { 0 };
	HANDLE hFound = FindFirstFileA(filepath.c_str(), &fd);
	bool res = hFound != INVALID_HANDLE_VALUE;
	FindClose(hFound);
	return res;
}

int GetProcByName(const std::string& procName, std::vector<DWORD>& res)
{
	char currProcName[255];

	PROCESSENTRY32 procList{};
	procList.dwSize = sizeof(procList);

	const HANDLE hProcList = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hProcList == INVALID_HANDLE_VALUE)
	{
		std::cerr << "[ERR] unable to create snapshot";
		return BAD_TARGET_PROCESS;
	}

	Process32First(hProcList, &procList);

	wcstombs_s(nullptr, currProcName, procList.szExeFile, 255);

	if (lstrcmpA(currProcName, procName.c_str()) == 0)
	{
		res.push_back(procList.th32ProcessID);
	}

	while (Process32Next(hProcList, &procList))
	{
		wcstombs_s(nullptr, currProcName, procList.szExeFile, 255);

		if (lstrcmpA(currProcName, procName.c_str()) == 0)
		{
			res.push_back(procList.th32ProcessID);
		}
	}
	return OK;
}

int processInput(const int argc, char* argv[], std::vector<DWORD>& pids, std::string& dllPath)
{
	if (argc != 5)
	{
		std::cerr << "[HELP] injector.exe --process <process name> --lib <path to dll>" << std::endl;
		std::cerr << "[HELP] injector.exe --pid <pid> --lib <path to dll>" << std::endl;
		return BAD_INPUT_CODE;
	}

	std::string procName, pid;

	if (std::string("--process") == argv[1])
	{
		procName = argv[2];
	}
	else if (std::string("--pid") == argv[1])
	{
		pid = argv[2];
	}
	else
	{
		std::cerr << "[HELP] injector.exe --process <process name> --lib <path to dll>" << std::endl;
		std::cerr << "[HELP] injector.exe --pid <pid> --lib <path to dll>" << std::endl;
		return BAD_INPUT_CODE;
	}

	if (std::string("--lib") == argv[3])
	{
		dllPath = argv[4];
	}
	else
	{
		std::cerr << "[HELP] injector.exe --process <process name> --lib <path to dll>" << std::endl;
		std::cerr << "[HELP] injector.exe --pid <pid> --lib <path to dll>" << std::endl;
		return BAD_INPUT_CODE;
	}

	if (!fileExists(dllPath))
	{
		std::cerr << "[ERR] dll \"" << dllPath << "\" not found" << std::endl;
		return BAD_INPUT_CODE;
	}

	if (pid.empty())
	{
		if (GetProcByName(procName.c_str(), pids) != OK)
		{
			return NO_TARGET_PROCESS;
		}
	}
	else
	{
		pids.push_back((DWORD)std::stoi(pid));
	}

	return 0;
}

int inject(const FARPROC funcAddress, const char* dllPath , DWORD pid)
{
	const HANDLE hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	if (hTargetProc == INVALID_HANDLE_VALUE)
	{
		std::cerr << "[ERR] unable to open target process " << pid << std::endl;
		return BAD_TARGET_PROCESS;
	}

	const LPVOID pathAddress = VirtualAllocEx(hTargetProc, nullptr, lstrlenA(dllPath) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (pathAddress == nullptr)
	{
		std::cerr << "[ERR] unable to allocate memory in target process " << pid << std::endl;
		CloseHandle(hTargetProc);
		return BAD_TARGET_PROCESS;
	}

	if (FALSE == WriteProcessMemory(hTargetProc, pathAddress, dllPath, lstrlenA(dllPath) + 1, nullptr))
	{
		std::cerr << "[ERR] unable to write dll path in target process " << pid << std::endl;
		VirtualFree(pathAddress, 0, MEM_RELEASE);
		CloseHandle(hTargetProc);
		return BAD_TARGET_PROCESS;
	}

	if (INVALID_HANDLE_VALUE == CreateRemoteThread(hTargetProc, nullptr, 0, (LPTHREAD_START_ROUTINE)funcAddress, pathAddress, 0, nullptr))
	{
		VirtualFree(pathAddress, 0, MEM_RELEASE);
		CloseHandle(hTargetProc);
		std::cerr << "[ERR] unable to create thread in target process";
		return THREAD_ERR;
	}

	CloseHandle(hTargetProc);

	return OK;
}

int main(const int argc, char* argv[])
{
	std::vector<DWORD> pids;
	std::string dllPath;
	int inputResult = processInput(argc, argv, pids, dllPath);
	if (inputResult != 0)
		return inputResult;

	const HMODULE hModule = GetModuleHandleA("kernel32.dll");
	if (hModule == INVALID_HANDLE_VALUE || hModule == nullptr)
	{
		std::cerr << "[ERR] kernel32.dll not found" << std::endl;
		return KERNEL32_ERR;
	}

	const FARPROC funcAddress = GetProcAddress(hModule, "LoadLibraryA");
	if (funcAddress == nullptr)
	{
		std::cerr << "[ERR] \"LoadLibraryA\" address not found";
		return KERNEL32_ERR;
	}

	for (auto it = pids.begin(); it != pids.end(); ++it)
	{
		DWORD pid = *it;
		inject(funcAddress, dllPath.c_str(), pid);
	}

	return 0;
}