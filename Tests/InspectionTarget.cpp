#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <iostream>

int main()
{
	constexpr SIZE_T size = 64 * 1024 * 1024;
	auto memory = static_cast<volatile BYTE*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
	if (!memory)
	{
		std::cerr << "VirtualAlloc failed: " << GetLastError() << "\n";
		return 1;
	}
	for (SIZE_T offset = 0; offset < size; offset += 4096)
		memory[offset] = 1;
	std::cout << "READY\n" << std::flush;
	std::cin.get();
	if (!VirtualFree(const_cast<BYTE*>(memory), 0, MEM_RELEASE))
	{
		std::cerr << "VirtualFree failed: " << GetLastError() << "\n";
		return 1;
	}
	return 0;
}
