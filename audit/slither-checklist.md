slither : 
At line:1 char:119
+ ... | Out-Null; slither . --config-file slither.config.json --json audit\ ...
+                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
Detector: arbitrary-send-eth
SecureSignatureVault.claim(address,uint256,uint256,bytes) (src/fixed/SecureSignatureVault.sol#36-49) sends eth to 
arbitrary user
	Dangerous calls:
	- (ok,None) = to.call{value: amount}() (src/fixed/SecureSignatureVault.sol#45)
VulnerableBounty.solve(string) (src/vulnerable/VulnerableBounty.sol#18-25) sends eth to arbitrary user
	Dangerous calls:
	- (ok,None) = msg.sender.call{value: address(this).balance}() (src/vulnerable/VulnerableBounty.sol#23)
VulnerableSignatureVault.claim(address,uint256,bytes) (src/vulnerable/VulnerableSignatureVault.sol#24-30) sends eth to 
arbitrary user
	Dangerous calls:
	- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableSignatureVault.sol#28)
VulnerableWallet.transferTo(address,uint256) (src/vulnerable/VulnerableWallet.sol#17-23) sends eth to arbitrary user
	Dangerous calls:
	- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableWallet.sol#21)
Reference: 
https://github.com/crytic/slither/wiki/Detector-Documentation#functions-that-send-ether-to-arbitrary-destinations

Detector: reentrancy-eth
Reentrancy in VulnerableAuction.bid() (src/vulnerable/VulnerableAuction.sol#13-23):
	External calls:
	- (ok,None) = highestBidder.call{value: highestBid}() (src/vulnerable/VulnerableAuction.sol#17)
	State variables written after the call(s):
	- highestBid = msg.value (src/vulnerable/VulnerableAuction.sol#22)
	VulnerableAuction.highestBid (src/vulnerable/VulnerableAuction.sol#11) can be used in cross function reentrancies:
	- VulnerableAuction.bid() (src/vulnerable/VulnerableAuction.sol#13-23)
	- VulnerableAuction.highestBid (src/vulnerable/VulnerableAuction.sol#11)
	- highestBidder = msg.sender (src/vulnerable/VulnerableAuction.sol#21)
	VulnerableAuction.highestBidder (src/vulnerable/VulnerableAuction.sol#10) can be used in cross function reentrancies:
	- VulnerableAuction.bid() (src/vulnerable/VulnerableAuction.sol#13-23)
	- VulnerableAuction.highestBidder (src/vulnerable/VulnerableAuction.sol#10)
Reentrancy in VulnerableVault.withdraw() (src/vulnerable/VulnerableVault.sol#11-20):
	External calls:
	- (sent,None) = msg.sender.call{value: bal}() (src/vulnerable/VulnerableVault.sol#16)
	State variables written after the call(s):
	- balances[msg.sender] = 0 (src/vulnerable/VulnerableVault.sol#19)
	VulnerableVault.balances (src/vulnerable/VulnerableVault.sol#5) can be used in cross function reentrancies:
	- VulnerableVault.balances (src/vulnerable/VulnerableVault.sol#5)
	- VulnerableVault.deposit() (src/vulnerable/VulnerableVault.sol#7-9)
	- VulnerableVault.withdraw() (src/vulnerable/VulnerableVault.sol#11-20)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#reentrancy-vulnerabilities-1

Detector: tx-origin
VulnerableWallet.transferTo(address,uint256) (src/vulnerable/VulnerableWallet.sol#17-23) uses tx.origin for 
authorization: require(bool,string)(tx.origin == owner,Not owner) (src/vulnerable/VulnerableWallet.sol#20)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#dangerous-usage-of-txorigin

Detector: missing-zero-check
VulnerableGovernance.execute(address)._newAdmin (src/vulnerable/VulnerableGovernance.sol#25) lacks a zero-check on :
		- treasuryTarget = _newAdmin (src/vulnerable/VulnerableGovernance.sol#28)
VulnerableSignatureVault.constructor(address)._signer (src/vulnerable/VulnerableSignatureVault.sol#18) lacks a 
zero-check on :
		- signer = _signer (src/vulnerable/VulnerableSignatureVault.sol#19)
VulnerableSignatureVault.claim(address,uint256,bytes).to (src/vulnerable/VulnerableSignatureVault.sol#24) lacks a 
zero-check on :
		- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableSignatureVault.sol#28)
VulnerableWallet.transferTo(address,uint256).to (src/vulnerable/VulnerableWallet.sol#17) lacks a zero-check on :
		- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableWallet.sol#21)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#missing-zero-address-validation

Detector: reentrancy-events
Reentrancy in SecureSignatureVault.claim(address,uint256,uint256,bytes) (src/fixed/SecureSignatureVault.sol#36-49):
	External calls:
	- (ok,None) = to.call{value: amount}() (src/fixed/SecureSignatureVault.sol#45)
	Event emitted after the call(s):
	- Claimed(to,amount,nonce) (src/fixed/SecureSignatureVault.sol#48)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#reentrancy-vulnerabilities-4

Detector: timestamp
SecureSignatureVault.claim(address,uint256,uint256,bytes) (src/fixed/SecureSignatureVault.sol#36-49) uses timestamp 
for comparisons
	Dangerous comparisons:
	- block.timestamp > deadline (src/fixed/SecureSignatureVault.sol#38)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#block-timestamp

Detector: solc-version
Version constraint ^0.8.13 contains known severe issues (https://solidity.readthedocs.io/en/latest/bugs.html)
	- VerbatimInvalidDeduplication
	- FullInlinerNonExpressionSplitArgumentEvaluationOrder
	- MissingSideEffectsOnSelectorAccess
	- StorageWriteRemovalBeforeConditionalTermination
	- AbiReencodingHeadOverflowWithStaticArrayCleanup
	- DirtyBytesArrayToStorage
	- InlineAssemblyMemorySideEffects
	- DataLocationChangeInInternalOverride
	- NestedCalldataArrayAbiReencodingSizeValidation.
It is used by:
	- ^0.8.13 (src/Counter.sol#2)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#incorrect-versions-of-solidity

Detector: low-level-calls
Low level call in Transaction.sendTransaction(address,uint256) (src/Transaction.sol#57-74):
	- (success,None) = to.call{value: amount}() (src/Transaction.sol#70)
Low level call in Transaction.withdraw(uint256) (src/Transaction.sol#77-91):
	- (success,None) = address(msg.sender).call{value: amount}() (src/Transaction.sol#87)
Low level call in ReentrancyAttacker.sweep() (src/attackers/ReentrancyAttacker.sol#32-36):
	- (ok,None) = owner.call{value: address(this).balance}() (src/attackers/ReentrancyAttacker.sol#34)
Low level call in SecureAuction.withdrawRefund() (src/fixed/SecureAuction.sol#36-45):
	- (ok,None) = msg.sender.call{value: amount}() (src/fixed/SecureAuction.sol#41)
Low level call in SecureBounty.reveal(string,bytes32) (src/fixed/SecureBounty.sol#41-54):
	- (ok,None) = msg.sender.call{value: reward}() (src/fixed/SecureBounty.sol#51)
Low level call in SecureSignatureVault.claim(address,uint256,uint256,bytes) (src/fixed/SecureSignatureVault.sol#36-49):
	- (ok,None) = to.call{value: amount}() (src/fixed/SecureSignatureVault.sol#45)
Low level call in SecureVault.withdraw() (src/fixed/SecureVault.sol#25-36):
	- (sent,None) = msg.sender.call{value: bal}() (src/fixed/SecureVault.sol#32)
Low level call in SecureWallet.transferTo(address,uint256) (src/fixed/SecureWallet.sol#19-23):
	- (ok,None) = to.call{value: amount}() (src/fixed/SecureWallet.sol#21)
Low level call in VulnerableAuction.bid() (src/vulnerable/VulnerableAuction.sol#13-23):
	- (ok,None) = highestBidder.call{value: highestBid}() (src/vulnerable/VulnerableAuction.sol#17)
Low level call in VulnerableBounty.solve(string) (src/vulnerable/VulnerableBounty.sol#18-25):
	- (ok,None) = msg.sender.call{value: address(this).balance}() (src/vulnerable/VulnerableBounty.sol#23)
Low level call in VulnerableSignatureVault.claim(address,uint256,bytes) 
(src/vulnerable/VulnerableSignatureVault.sol#24-30):
	- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableSignatureVault.sol#28)
Low level call in VulnerableVault.withdraw() (src/vulnerable/VulnerableVault.sol#11-20):
	- (sent,None) = msg.sender.call{value: bal}() (src/vulnerable/VulnerableVault.sol#16)
Low level call in VulnerableWallet.transferTo(address,uint256) (src/vulnerable/VulnerableWallet.sol#17-23):
	- (ok,None) = to.call{value: amount}() (src/vulnerable/VulnerableWallet.sol#21)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#low-level-calls

Detector: missing-inheritance
Transaction (src/Transaction.sol#8-104) should inherit from IVoteToken (src/vulnerable/VulnerableGovernance.sol#4-6)
SecureVault (src/fixed/SecureVault.sol#11-37) should inherit from IEtherVault 
(src/attackers/ReentrancyAttacker.sol#4-7)
VulnerableVault (src/vulnerable/VulnerableVault.sol#4-21) should inherit from IEtherVault 
(src/attackers/ReentrancyAttacker.sol#4-7)
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#missing-inheritance

Detector: naming-convention
Parameter VulnerableGovernance.execute(address)._newAdmin (src/vulnerable/VulnerableGovernance.sol#25) is not in 
mixedCase
Reference: https://github.com/crytic/slither/wiki/Detector-Documentation#conformance-to-solidity-naming-conventions

Detector: constable-states
MockERC20.decimals (src/Balance.sol#7) should be constant 
MockERC20.name (src/Balance.sol#5) should be constant 
MockERC20.symbol (src/Balance.sol#6) should be constant 
VulnerableToken.name (src/vulnerable/VulnerableToken.sol#5) should be constant 
Reference: 
https://github.com/crytic/slither/wiki/Detector-Documentation#state-variables-that-could-be-declared-constant

Detector: immutable-states
VulnerableGovernance.govToken (src/vulnerable/VulnerableGovernance.sol#9) should be immutable 
VulnerableToken.owner (src/vulnerable/VulnerableToken.sol#6) should be immutable 
VulnerableWallet.owner (src/vulnerable/VulnerableWallet.sol#9) should be immutable 
Reference: 
https://github.com/crytic/slither/wiki/Detector-Documentation#state-variables-that-could-be-declared-immutable
'forge clean' running (wd: C:\Users\e10136898\Documents\Ethershield)
'forge config --json' running
'forge build --build-info --deny never --skip ./test/** ./script/** --force' running (wd: C:\Users\e10136898\Documents\Ethershield)
**THIS CHECKLIST IS NOT COMPLETE**. Use `--show-ignored-findings` to show all the results.
Summary
 - [arbitrary-send-eth](#arbitrary-send-eth) (4 results) (High)
 - [reentrancy-eth](#reentrancy-eth) (2 results) (High)
 - [tx-origin](#tx-origin) (1 results) (Medium)
 - [missing-zero-check](#missing-zero-check) (4 results) (Low)
 - [reentrancy-events](#reentrancy-events) (1 results) (Low)
 - [timestamp](#timestamp) (1 results) (Low)
 - [solc-version](#solc-version) (1 results) (Informational)
 - [low-level-calls](#low-level-calls) (13 results) (Informational)
 - [missing-inheritance](#missing-inheritance) (3 results) (Informational)
 - [naming-convention](#naming-convention) (1 results) (Informational)
 - [constable-states](#constable-states) (4 results) (Optimization)
 - [immutable-states](#immutable-states) (3 results) (Optimization)
## arbitrary-send-eth
Impact: High
Confidence: Medium
 - [ ] ID-0
[SecureSignatureVault.claim(address,uint256,uint256,bytes)](src/fixed/SecureSignatureVault.sol#L36-L49) sends eth to arbitrary user
	Dangerous calls:
	- [(ok,None) = to.call{value: amount}()](src/fixed/SecureSignatureVault.sol#L45)

src/fixed/SecureSignatureVault.sol#L36-L49


 - [ ] ID-1
[VulnerableWallet.transferTo(address,uint256)](src/vulnerable/VulnerableWallet.sol#L17-L23) sends eth to arbitrary user
	Dangerous calls:
	- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableWallet.sol#L21)

src/vulnerable/VulnerableWallet.sol#L17-L23


 - [ ] ID-2
[VulnerableSignatureVault.claim(address,uint256,bytes)](src/vulnerable/VulnerableSignatureVault.sol#L24-L30) sends eth to arbitrary user
	Dangerous calls:
	- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableSignatureVault.sol#L28)

src/vulnerable/VulnerableSignatureVault.sol#L24-L30


 - [ ] ID-3
[VulnerableBounty.solve(string)](src/vulnerable/VulnerableBounty.sol#L18-L25) sends eth to arbitrary user
	Dangerous calls:
	- [(ok,None) = msg.sender.call{value: address(this).balance}()](src/vulnerable/VulnerableBounty.sol#L23)

src/vulnerable/VulnerableBounty.sol#L18-L25


## reentrancy-eth
Impact: High
Confidence: Medium
 - [ ] ID-4
Reentrancy in [VulnerableAuction.bid()](src/vulnerable/VulnerableAuction.sol#L13-L23):
	External calls:
	- [(ok,None) = highestBidder.call{value: highestBid}()](src/vulnerable/VulnerableAuction.sol#L17)
	State variables written after the call(s):
	- [highestBid = msg.value](src/vulnerable/VulnerableAuction.sol#L22)
	[VulnerableAuction.highestBid](src/vulnerable/VulnerableAuction.sol#L11) can be used in cross function reentrancies:
	- [VulnerableAuction.bid()](src/vulnerable/VulnerableAuction.sol#L13-L23)
	- [VulnerableAuction.highestBid](src/vulnerable/VulnerableAuction.sol#L11)
	- [highestBidder = msg.sender](src/vulnerable/VulnerableAuction.sol#L21)
	[VulnerableAuction.highestBidder](src/vulnerable/VulnerableAuction.sol#L10) can be used in cross function reentrancies:
	- [VulnerableAuction.bid()](src/vulnerable/VulnerableAuction.sol#L13-L23)
	- [VulnerableAuction.highestBidder](src/vulnerable/VulnerableAuction.sol#L10)

src/vulnerable/VulnerableAuction.sol#L13-L23


 - [ ] ID-5
Reentrancy in [VulnerableVault.withdraw()](src/vulnerable/VulnerableVault.sol#L11-L20):
	External calls:
	- [(sent,None) = msg.sender.call{value: bal}()](src/vulnerable/VulnerableVault.sol#L16)
	State variables written after the call(s):
	- [balances[msg.sender] = 0](src/vulnerable/VulnerableVault.sol#L19)
	[VulnerableVault.balances](src/vulnerable/VulnerableVault.sol#L5) can be used in cross function reentrancies:
	- [VulnerableVault.balances](src/vulnerable/VulnerableVault.sol#L5)
	- [VulnerableVault.deposit()](src/vulnerable/VulnerableVault.sol#L7-L9)
	- [VulnerableVault.withdraw()](src/vulnerable/VulnerableVault.sol#L11-L20)

src/vulnerable/VulnerableVault.sol#L11-L20


## tx-origin
Impact: Medium
Confidence: Medium
 - [ ] ID-6
[VulnerableWallet.transferTo(address,uint256)](src/vulnerable/VulnerableWallet.sol#L17-L23) uses tx.origin for authorization: [require(bool,string)(tx.origin == owner,Not owner)](src/vulnerable/VulnerableWallet.sol#L20)

src/vulnerable/VulnerableWallet.sol#L17-L23


## missing-zero-check
Impact: Low
Confidence: Medium
 - [ ] ID-7
[VulnerableGovernance.execute(address)._newAdmin](src/vulnerable/VulnerableGovernance.sol#L25) lacks a zero-check on :
		- [treasuryTarget = _newAdmin](src/vulnerable/VulnerableGovernance.sol#L28)

src/vulnerable/VulnerableGovernance.sol#L25


 - [ ] ID-8
[VulnerableWallet.transferTo(address,uint256).to](src/vulnerable/VulnerableWallet.sol#L17) lacks a zero-check on :
		- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableWallet.sol#L21)

src/vulnerable/VulnerableWallet.sol#L17


 - [ ] ID-9
[VulnerableSignatureVault.claim(address,uint256,bytes).to](src/vulnerable/VulnerableSignatureVault.sol#L24) lacks a zero-check on :
		- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableSignatureVault.sol#L28)

src/vulnerable/VulnerableSignatureVault.sol#L24


 - [ ] ID-10
[VulnerableSignatureVault.constructor(address)._signer](src/vulnerable/VulnerableSignatureVault.sol#L18) lacks a zero-check on :
		- [signer = _signer](src/vulnerable/VulnerableSignatureVault.sol#L19)

src/vulnerable/VulnerableSignatureVault.sol#L18


## reentrancy-events
Impact: Low
Confidence: Medium
 - [ ] ID-11
Reentrancy in [SecureSignatureVault.claim(address,uint256,uint256,bytes)](src/fixed/SecureSignatureVault.sol#L36-L49):
	External calls:
	- [(ok,None) = to.call{value: amount}()](src/fixed/SecureSignatureVault.sol#L45)
	Event emitted after the call(s):
	- [Claimed(to,amount,nonce)](src/fixed/SecureSignatureVault.sol#L48)

src/fixed/SecureSignatureVault.sol#L36-L49


## timestamp
Impact: Low
Confidence: Medium
 - [ ] ID-12
[SecureSignatureVault.claim(address,uint256,uint256,bytes)](src/fixed/SecureSignatureVault.sol#L36-L49) uses timestamp for comparisons
	Dangerous comparisons:
	- [block.timestamp > deadline](src/fixed/SecureSignatureVault.sol#L38)

src/fixed/SecureSignatureVault.sol#L36-L49


## solc-version
Impact: Informational
Confidence: High
 - [ ] ID-13
Version constraint ^0.8.13 contains known severe issues (https://solidity.readthedocs.io/en/latest/bugs.html)
	- VerbatimInvalidDeduplication
. analyzed (57 contracts with 102 detectors), 38 result(s) found
	- FullInlinerNonExpressionSplitArgumentEvaluationOrder
	- MissingSideEffectsOnSelectorAccess
	- StorageWriteRemovalBeforeConditionalTermination
	- AbiReencodingHeadOverflowWithStaticArrayCleanup
	- DirtyBytesArrayToStorage
	- InlineAssemblyMemorySideEffects
	- DataLocationChangeInInternalOverride
	- NestedCalldataArrayAbiReencodingSizeValidation.
It is used by:
	- [^0.8.13](src/Counter.sol#L2)

src/Counter.sol#L2


## low-level-calls
Impact: Informational
Confidence: High
 - [ ] ID-14
Low level call in [VulnerableAuction.bid()](src/vulnerable/VulnerableAuction.sol#L13-L23):
	- [(ok,None) = highestBidder.call{value: highestBid}()](src/vulnerable/VulnerableAuction.sol#L17)

src/vulnerable/VulnerableAuction.sol#L13-L23


 - [ ] ID-15
Low level call in [VulnerableBounty.solve(string)](src/vulnerable/VulnerableBounty.sol#L18-L25):
	- [(ok,None) = msg.sender.call{value: address(this).balance}()](src/vulnerable/VulnerableBounty.sol#L23)

src/vulnerable/VulnerableBounty.sol#L18-L25


 - [ ] ID-16
Low level call in [SecureBounty.reveal(string,bytes32)](src/fixed/SecureBounty.sol#L41-L54):
	- [(ok,None) = msg.sender.call{value: reward}()](src/fixed/SecureBounty.sol#L51)

src/fixed/SecureBounty.sol#L41-L54


 - [ ] ID-17
Low level call in [SecureSignatureVault.claim(address,uint256,uint256,bytes)](src/fixed/SecureSignatureVault.sol#L36-L49):
	- [(ok,None) = to.call{value: amount}()](src/fixed/SecureSignatureVault.sol#L45)

src/fixed/SecureSignatureVault.sol#L36-L49


 - [ ] ID-18
Low level call in [VulnerableWallet.transferTo(address,uint256)](src/vulnerable/VulnerableWallet.sol#L17-L23):
	- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableWallet.sol#L21)

src/vulnerable/VulnerableWallet.sol#L17-L23


 - [ ] ID-19
Low level call in [Transaction.sendTransaction(address,uint256)](src/Transaction.sol#L57-L74):
	- [(success,None) = to.call{value: amount}()](src/Transaction.sol#L70)

src/Transaction.sol#L57-L74


 - [ ] ID-20
Low level call in [Transaction.withdraw(uint256)](src/Transaction.sol#L77-L91):
	- [(success,None) = address(msg.sender).call{value: amount}()](src/Transaction.sol#L87)

src/Transaction.sol#L77-L91


 - [ ] ID-21
Low level call in [SecureWallet.transferTo(address,uint256)](src/fixed/SecureWallet.sol#L19-L23):
	- [(ok,None) = to.call{value: amount}()](src/fixed/SecureWallet.sol#L21)

src/fixed/SecureWallet.sol#L19-L23


 - [ ] ID-22
Low level call in [ReentrancyAttacker.sweep()](src/attackers/ReentrancyAttacker.sol#L32-L36):
	- [(ok,None) = owner.call{value: address(this).balance}()](src/attackers/ReentrancyAttacker.sol#L34)

src/attackers/ReentrancyAttacker.sol#L32-L36


 - [ ] ID-23
Low level call in [VulnerableSignatureVault.claim(address,uint256,bytes)](src/vulnerable/VulnerableSignatureVault.sol#L24-L30):
	- [(ok,None) = to.call{value: amount}()](src/vulnerable/VulnerableSignatureVault.sol#L28)

src/vulnerable/VulnerableSignatureVault.sol#L24-L30


 - [ ] ID-24
Low level call in [SecureVault.withdraw()](src/fixed/SecureVault.sol#L25-L36):
	- [(sent,None) = msg.sender.call{value: bal}()](src/fixed/SecureVault.sol#L32)

src/fixed/SecureVault.sol#L25-L36


 - [ ] ID-25
Low level call in [SecureAuction.withdrawRefund()](src/fixed/SecureAuction.sol#L36-L45):
	- [(ok,None) = msg.sender.call{value: amount}()](src/fixed/SecureAuction.sol#L41)

src/fixed/SecureAuction.sol#L36-L45


 - [ ] ID-26
Low level call in [VulnerableVault.withdraw()](src/vulnerable/VulnerableVault.sol#L11-L20):
	- [(sent,None) = msg.sender.call{value: bal}()](src/vulnerable/VulnerableVault.sol#L16)

src/vulnerable/VulnerableVault.sol#L11-L20


## missing-inheritance
Impact: Informational
Confidence: High
 - [ ] ID-27
[SecureVault](src/fixed/SecureVault.sol#L11-L37) should inherit from [IEtherVault](src/attackers/ReentrancyAttacker.sol#L4-L7)

src/fixed/SecureVault.sol#L11-L37


 - [ ] ID-28
[VulnerableVault](src/vulnerable/VulnerableVault.sol#L4-L21) should inherit from [IEtherVault](src/attackers/ReentrancyAttacker.sol#L4-L7)

src/vulnerable/VulnerableVault.sol#L4-L21


 - [ ] ID-29
[Transaction](src/Transaction.sol#L8-L104) should inherit from [IVoteToken](src/vulnerable/VulnerableGovernance.sol#L4-L6)

src/Transaction.sol#L8-L104


## naming-convention
Impact: Informational
Confidence: High
 - [ ] ID-30
Parameter [VulnerableGovernance.execute(address)._newAdmin](src/vulnerable/VulnerableGovernance.sol#L25) is not in mixedCase

src/vulnerable/VulnerableGovernance.sol#L25


## constable-states
Impact: Optimization
Confidence: High
 - [ ] ID-31
[VulnerableToken.name](src/vulnerable/VulnerableToken.sol#L5) should be constant 

src/vulnerable/VulnerableToken.sol#L5


 - [ ] ID-32
[MockERC20.name](src/Balance.sol#L5) should be constant 

src/Balance.sol#L5


 - [ ] ID-33
[MockERC20.symbol](src/Balance.sol#L6) should be constant 

src/Balance.sol#L6


 - [ ] ID-34
[MockERC20.decimals](src/Balance.sol#L7) should be constant 

src/Balance.sol#L7


## immutable-states
Impact: Optimization
Confidence: High
 - [ ] ID-35
[VulnerableGovernance.govToken](src/vulnerable/VulnerableGovernance.sol#L9) should be immutable 

src/vulnerable/VulnerableGovernance.sol#L9


 - [ ] ID-36
[VulnerableWallet.owner](src/vulnerable/VulnerableWallet.sol#L9) should be immutable 

src/vulnerable/VulnerableWallet.sol#L9


 - [ ] ID-37
[VulnerableToken.owner](src/vulnerable/VulnerableToken.sol#L6) should be immutable 

src/vulnerable/VulnerableToken.sol#L6


