#include "PeFile.h"

// Read whole file into m_Data and parse its headers.
bool CPeFile::Load(IN const char* pszPath)
{
	bool status = false;

	HANDLE hFile = CreateFileA(pszPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (hFile != INVALID_HANDLE_VALUE)
	{
		LARGE_INTEGER liSize;
		status = GetFileSizeEx(hFile, &liSize) != FALSE;
		if (status)
		{
			m_Data.resize((size_t)liSize.QuadPart);

			DWORD dwRead = 0;
			status = m_Data.empty() || ReadFile(hFile, m_Data.data(), (DWORD)m_Data.size(), &dwRead, NULL);
			if (status)
			{
				status = ParseHeaders();
				if (!status)
				{
					DBG_ERROR("%s, ParseHeaders failed for %s", __FUNCTION__, pszPath);
				}
			}
			else
			{
				DBG_ERROR("%s, ReadFile failed for %s (%lu)", __FUNCTION__, pszPath, GetLastError());
			}
		}
		else
		{
			DBG_ERROR("%s, GetFileSizeEx failed for %s (%lu)", __FUNCTION__, pszPath, GetLastError());
		}

		CloseHandle(hFile);
	}
	else
	{
		DBG_ERROR("%s, CreateFile failed for %s (%lu)", __FUNCTION__, pszPath, GetLastError());
	}

	return status;
}

// Write m_Data out to a new file.
bool CPeFile::Save(IN const char* pszPath)
{
	bool status = false;

	HANDLE hFile = CreateFileA(pszPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
	if (hFile != INVALID_HANDLE_VALUE)
	{
		DWORD dwWritten = 0;
		status = WriteFile(hFile, m_Data.data(), (DWORD)m_Data.size(), &dwWritten, NULL) && dwWritten == m_Data.size();
		if (!status)
		{
			DBG_ERROR("%s, WriteFile failed for %s", __FUNCTION__, pszPath);
		}

		CloseHandle(hFile);
	}
	else
	{
		DBG_ERROR("%s, CreateFile failed for %s (%lu)", __FUNCTION__, pszPath, GetLastError());
	}

	return status;
}

// Get the Security directory entry (points to the Authenticode signature).
IMAGE_DATA_DIRECTORY CPeFile::SecurityDir() const
{
	if (m_wMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		return ((IMAGE_OPTIONAL_HEADER64*)m_pOptionalHeader)->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
	return ((IMAGE_OPTIONAL_HEADER32*)m_pOptionalHeader)->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
}

// Set the Security directory entry (certificate offset/size).
void CPeFile::SetSecurityDir(IN DWORD dwOffset, IN DWORD dwSize)
{
	if (m_wMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
	{
		auto pOpt = (IMAGE_OPTIONAL_HEADER64*)m_pOptionalHeader;
		pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = dwOffset;
		pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = dwSize;
	}
	else
	{
		auto pOpt = (IMAGE_OPTIONAL_HEADER32*)m_pOptionalHeader;
		pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = dwOffset;
		pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = dwSize;
	}
}

// Patch the PE checksum field.
void CPeFile::SetChecksum(IN DWORD dwChecksum)
{
	if (m_wMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		((IMAGE_OPTIONAL_HEADER64*)m_pOptionalHeader)->CheckSum = dwChecksum;
	else
		((IMAGE_OPTIONAL_HEADER32*)m_pOptionalHeader)->CheckSum = dwChecksum;
}

// Walk DOS header -> NT header -> optional header and cache m_pOptionalHeader / m_wMagic.
bool CPeFile::ParseHeaders()
{
	bool status = false;

	m_pOptionalHeader = nullptr;
	if (m_Data.size() >= sizeof(IMAGE_DOS_HEADER))
	{
		auto pDosHeader = (IMAGE_DOS_HEADER*)m_Data.data();
		if (pDosHeader->e_magic == IMAGE_DOS_SIGNATURE &&
			(size_t)pDosHeader->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + 2 <= m_Data.size())
		{
			BYTE* pNtHeader = m_Data.data() + pDosHeader->e_lfanew;
			if (*(DWORD*)pNtHeader == IMAGE_NT_SIGNATURE)
			{
				auto pFileHeader = (IMAGE_FILE_HEADER*)(pNtHeader + 4);
				m_pOptionalHeader = (BYTE*)pFileHeader + sizeof(IMAGE_FILE_HEADER);
				m_wMagic = *(WORD*)m_pOptionalHeader; // PE32 or PE64

				status = (m_wMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC || m_wMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC);
				if (!status)
				{
					DBG_ERROR("%s, unknown optional header magic 0x%x", __FUNCTION__, m_wMagic);
					m_pOptionalHeader = nullptr;
				}
			}
			else
			{
				DBG_ERROR("%s, missing NT signature", __FUNCTION__);
			}
		}
		else
		{
			DBG_ERROR("%s, missing or out-of-range DOS header", __FUNCTION__);
		}
	}
	else
	{
		DBG_ERROR("%s, file too small to be a pe", __FUNCTION__);
	}

	return status;
}
