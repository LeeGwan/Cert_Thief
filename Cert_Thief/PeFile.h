#pragma once

#include "Common.h"

// thin wrapper around a pe file's bytes + a pointer into its optional header.
// keeps the "which bitness is this" check in one place instead of scattered
// 32/64 bit everywhere.
class CPeFile
{
public:
	// Load a PE file.
	bool Load(IN const char* pszPath);
	// Save the PE file.
	bool Save(IN const char* pszPath);

	bool IsValid() const { return m_pOptionalHeader != nullptr; }
	std::vector<BYTE>& Bytes() { return m_Data; }
	size_t Size() const { return m_Data.size(); }

	// Get the security directory.
	IMAGE_DATA_DIRECTORY SecurityDir() const;
	// Set the security directory.
	void SetSecurityDir(IN DWORD dwOffset, IN DWORD dwSize);
	// Set the PE checksum.
	void SetChecksum(IN DWORD dwChecksum);

	// call after resizing/appending to the byte buffer -- vector reallocs move the
	// data around so the old header pointer is garbage otherwise
	// Refresh the header pointers.
	bool RefreshHeaders() { return ParseHeaders(); }

private:
	bool ParseHeaders();

	std::vector<BYTE> m_Data;
	BYTE* m_pOptionalHeader = nullptr;
	WORD m_wMagic = 0;
};
