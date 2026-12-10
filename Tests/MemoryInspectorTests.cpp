#define wmain InspectorEntryPoint
#include "..\MemoryInspector\MemoryInspector.cpp"
#undef wmain

namespace
{
	void Check(bool condition, const char* message)
	{
		if (!condition)
			throw std::runtime_error(message);
	}

	Module Candidate(const std::wstring& name, const std::wstring& path, const std::wstring& company)
	{
		Module module;
		module.name = name;
		module.path = path;
		module.version.company = company;
		Classify(module, L"C:\\Windows", L"C:\\Tools\\Inspector\\");
		return module;
	}
}

int main()
{
	try
	{
		Check(ParsePid(L"12345") == 12345, "Decimal PID");
		Check(ParsePid(L"00042") == 42, "Leading-zero PID");
		Check(ParsePid(L"4294967295") == (std::numeric_limits<DWORD>::max)(), "Maximum PID");
		Check(OptionEquals(L"--PID", L"--pid"), "Case-insensitive option compare");
		Check(ParseMinutes(L"5") == 5, "Observation duration minutes");
		Check(IsBlank(L""), "Empty string is blank");
		Check(IsBlank(L" \t\r\n"), "Whitespace-only string is blank");
		Check(!IsBlank(L"Unavailable"), "Non-whitespace string is not blank");
		for (const auto invalid : { L"", L"0", L"-1", L"1.5", L"12x" })
		{
			bool rejected = false;
			try { ParseMinutes(invalid); }
			catch (const std::runtime_error&) { rejected = true; }
			Check(rejected, "Invalid observation duration rejected");
		}
		for (const auto invalid : { L"", L"0", L"-1", L"+1", L"12x", L" 12", L"12 ", L"4294967296" })
		{
			bool rejected = false;
			try { ParsePid(invalid); }
			catch (const std::runtime_error&) { rejected = true; }
			Check(rejected, "Invalid PID rejected");
		}
		RequireRunning(GetCurrentProcess());
		Check(ProcessArchitecture(GetCurrentProcess()) == sizeof(void*) * 8, "Self architecture");
		Check(!ReadIdentity(GetCurrentProcess()).user.empty(), "Same-user identity");
		Check(Mb(0) == L"0.0", "Zero MB formatting");
		Check(Mb(1048576) == L"1.0", "MB conversion");
		Check(Mb(1572864) == L"1.5", "One-decimal precision");
		Check(IsWithin(L"c:\\WINDOWS\\System32\\kernel32.dll", L"C:\\Windows"), "Case-insensitive Windows path");
		Check(IsWithin(L"C:\\Tools\\Inspector\\app.dll", L"C:\\Tools\\Inspector\\"), "Trailing separator");
		Check(!IsWithin(L"C:\\Windows.old\\evil.dll", L"C:\\Windows"), "Windows prefix boundary");
		Check(!IsWithin(L"C:\\Tools\\InspectorExtra\\evil.dll", L"C:\\Tools\\Inspector"), "Application prefix boundary");
		Check(IsWithin(L"C:\\app.dll", L"C:\\"), "Root application directory");
		Check(!IsWithin(L"D:\\app.dll", L"C:\\"), "Other drive");
		Check(!IsWithin(L"C:\\app.dll", L""), "Empty directory");
		Check(IsWithin(L"\\\\server\\share\\app.dll", L"\\\\server\\share"), "UNC path");
		Check(NormalizeModulePathForFileApis(L"\\SystemRoot\\System32\\kernel32.dll", L"C:\\Windows") ==
			L"C:\\Windows\\System32\\kernel32.dll", "SystemRoot path normalized to Windows directory");
		Check(NormalizeModulePathForFileApis(L"\\??\\C:\\Windows\\System32\\kernel32.dll", L"C:\\Windows") ==
			L"C:\\Windows\\System32\\kernel32.dll", "NT path prefix removed");
		Check(StripNumericDllAliasSuffix(L"C:\\Windows\\System32\\CsXumd32_21408.dll") ==
			L"C:\\Windows\\System32\\CsXumd32.dll", "Numeric DLL alias suffix stripped");
		Check(StripNumericDllAliasSuffix(L"C:\\Windows\\System32\\ControlLib32.dll").empty(), "Non-aliased DLL unchanged");
		const auto aliasCandidates = VersionPathCandidates(L"C:\\Windows\\System32\\CsXumd32_21408.dll", L"C:\\Windows", 32);
		auto hasCandidate = [&](const std::wstring& candidate)
		{
			return std::any_of(aliasCandidates.begin(), aliasCandidates.end(), [&](const std::wstring& value)
				{ return CompareStringOrdinal(value.c_str(), -1, candidate.c_str(), -1, TRUE) == CSTR_EQUAL; });
		};
		Check(hasCandidate(L"C:\\Windows\\System32\\CsXumd32_21408.dll"), "Alias candidates include original path");
		Check(hasCandidate(L"C:\\Windows\\System32\\CsXumd32.dll"), "Alias candidates include stripped System32 path");
		Check(hasCandidate(L"C:\\Windows\\SysWOW64\\CsXumd32_21408.dll"), "Alias candidates include SysWOW64 path");
		Check(hasCandidate(L"C:\\Windows\\SysWOW64\\CsXumd32.dll"), "Alias candidates include stripped SysWOW64 path");
		Check(hasCandidate(L"C:\\Windows\\Sysnative\\CsXumd32_21408.dll"), "Alias candidates include Sysnative path");
		Check(hasCandidate(L"C:\\Windows\\Sysnative\\CsXumd32.dll"), "Alias candidates include stripped Sysnative path");
		Check(Candidate(L"kernel32.dll", L"C:\\Windows\\System32\\kernel32.dll", L"Microsoft Corporation").reasons.empty(), "Windows module not flagged");
		Check(Candidate(L"app.dll", L"C:\\Tools\\Inspector\\app.dll", L"Example Company").reasons.empty(), "Application dependency not flagged");
		Check(Candidate(L"other.dll", L"D:\\Vendor\\other.dll", L"Example Company").reasons.size() == 1, "Rule A");
		const wchar_t* vendors[] = { L"CrowdStrike", L"SentinelOne", L"Tanium", L"Nexthink", L"Datadog",
			L"Dynatrace", L"AppDynamics", L"Cisco", L"VMware", L"Citrix", L"BeyondTrust", L"Microsoft Defender" };
		for (const auto vendor : vendors)
		{
			const auto module = Candidate(L"ordinary.dll", L"C:\\Windows\\ordinary.dll", std::wstring(vendor) + L" Corporation");
			Check(module.reasons.size() == 1 && module.reasons[0].find(L"Rule B:") == 0, "Rule B vendor matching");
		}
		const wchar_t* patterns[] = { L"SENSE", L"CROWD", L"FALCON", L"SENTINEL", L"TANIUM", L"DTRACE", L"APPD", L"DDOG", L"NEXTHINK" };
		for (const auto pattern : patterns)
		{
			const auto module = Candidate(std::wstring(pattern) + L"_agent.dll", L"C:\\Windows\\agent.dll", L"Example");
			Check(module.reasons.size() == 1 && module.reasons[0].find(L"Rule C:") == 0, "Rule C case-insensitive matching");
		}
		const auto combined = Candidate(L"falcon.dll", L"D:\\Vendor\\falcon.dll", L"CrowdStrike");
		Check(combined.reasons.size() == 3, "Combined heuristic reasons");
		const auto hotpatch = Candidate(L"ntdll_hotpatch.dll", L"C:\\Windows\\Hotpatch\\ntdll_hotpatch.dll", L"Microsoft Corporation");
		Check(hotpatch.hotpatch, "Windows hotpatch module detected");
		Check(hotpatch.reasons.empty(), "Hotpatch module excluded from injected heuristics");
		const auto hotpatchSuffix = Candidate(L"kernelbase_hotpatch.dll", L"C:\\Windows\\System32\\kernelbase_hotpatch.dll", L"Microsoft Corporation");
		Check(hotpatchSuffix.hotpatch, "*_hotpatch.dll suffix detected");
		Check(!Candidate(L"unknown.dll", L"", L"Unavailable").microsoft, "Missing company classification");
		Check(Candidate(L"agent.dll", L"C:\\Windows\\agent.dll", L"MICROSOFT CORPORATION").microsoft, "Case-insensitive Microsoft classification");
		Check(CsvField(L"a,\"b\"\r\nc") == L"\"a,\"\"b\"\"\r\nc\"", "CSV escaping");
		Check(CsvField(L"=1+1") == L"\"'=1+1\"", "CSV formula injection neutralized");
		Check(CsvField(L"  @SUM(A1:A2)") == L"\"'  @SUM(A1:A2)\"", "CSV formula with leading whitespace neutralized");
		Check(CsvField(L"\r\n+SUM(A1:A2)") == L"\"'\r\n+SUM(A1:A2)\"", "CSV formula with CR/LF whitespace neutralized");
		Check(CsvField(L"Normal.dll") == L"\"Normal.dll\"", "Ordinary CSV text unchanged");
		Check(NormalizeModulePathForFileApis(L"\\\\?\\UNC\\Server\\Share\\app.dll", L"C:\\Windows") ==
			L"\\\\Server\\Share\\app.dll", "Extended UNC path normalized");
		Check(NormalizeModulePathForFileApis(L"\\??\\UNC\\Server\\Share\\app.dll", L"C:\\Windows") ==
			L"\\\\Server\\Share\\app.dll", "NT UNC path normalized");
		Check(ResidentBytesForPage(4096, 0, 4096) == 4096, "Resident page-aligned image accounting");
		Check(ResidentBytesForPage(5000, 4096, 4096) == 904, "Resident partial final-page accounting");
		Check(FileName(L"C:\\Tools\\app.dll") == L"app.dll", "Module basename");
		Check(Utf8(L"\u00e9\u6d4b") == "\xc3\xa9\xe6\xb5\x8b", "Unicode UTF-8 conversion");
		std::wostringstream record;
		PrintModule(record, combined);
		Check(record.str().find(L"*** POTENTIALLY INJECTED ***\nModule Name:") == 0, "Flag before record");
		Check(record.str().find(L"Base: 0x" + std::wstring(sizeof(void*) * 2, L'0')) != std::wstring::npos, "Architecture-width address");
		std::cout << "All MemoryInspector unit tests passed.\n";
		return 0;
	}
	catch (const std::exception& error)
	{
		std::cerr << "Test failure: " << error.what() << "\n";
		return 1;
	}
}
