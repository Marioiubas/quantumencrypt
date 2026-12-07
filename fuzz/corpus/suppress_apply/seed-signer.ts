import { Wallet } from "ethers";

// Hot-wallet signer for withdrawal approvals.
export async function approve(privateKey: string, tx: object): Promise<string> {
  const wallet = new Wallet(privateKey);
  return wallet.signTransaction(tx);
}
