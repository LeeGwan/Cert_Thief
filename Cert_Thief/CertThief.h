#pragma once

#include "Common.h"
#include "PeFile.h"

// does the actual rip-and-splice. options are just setters, call Run() last.
class CCertThief
{
public:
	void CorruptCert(IN bool bEnable)  { m_bCorrupt = bEnable; }
	void AlignCert(IN bool bEnable)    { m_bAlign = bEnable; }
	void FixChecksum(IN bool bEnable)  { m_bFixChecksum = bEnable; }

	// Copy the certificate to the output file.
	bool Run(IN const char* pszSignedPath, IN const char* pszPayloadPath, IN const char* pszOutPath);

private:
	// Extract the certificate.
	bool ExtractCertificate();
	// Print the certificate chain.
	void PrintCertificateChain();
	// Add the certificate to the payload.
	bool MergeCertIntoPayload();
	// Recalculate the output checksum.
	bool RecalculateChecksum(IN const char* pszOutPath);
	// Print the image hash.
	void PrintImageHash();

	CPeFile m_SignedPe;
	CPeFile m_PayloadPe;
	std::vector<BYTE> m_CertBuffer;
	size_t m_cbCertOffset = 0;
	bool m_bCorrupt = false;
	bool m_bAlign = true;
	bool m_bFixChecksum = true;
};
