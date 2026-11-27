#pragma once

#include "Common.h"
#include "PeFile.h"

// does the actual rip-and-splice. options are just setters, call Run() last.
class CCertThief
{
public:
	void CorruptCert(bool bEnable)  { m_bCorrupt = bEnable; }
	void AlignCert(bool bEnable)    { m_bAlign = bEnable; }
	void FixChecksum(bool bEnable)  { m_bFixChecksum = bEnable; }

	bool Run(const char* pszSignedPath, const char* pszPayloadPath, const char* pszOutPath);

private:
	bool ExtractCertificate();
	void PrintCertificateChain();
	bool MergeCertIntoPayload();
	bool RecalculateChecksum(const char* pszOutPath);
	void PrintImageHash();

	CPeFile m_SignedPe;
	CPeFile m_PayloadPe;
	std::vector<BYTE> m_CertBuffer;
	size_t m_cbCertOffset = 0;
	bool m_bCorrupt = false;
	bool m_bAlign = true;
	bool m_bFixChecksum = true;
};
