#!/usr/bin/env python3
"""File Secure Suite cryptographic engine - FSS3 format.

This module is the complete FSS3 engine (password and keys) and the
reference implementation of the format. File Secure Suite 3 desktop uses it
as is. The other apps of the ecosystem (FSS3 Mobile, SonarLink and
QRVaultLink, desktop and mobile) contain only the password mode, written
into their own code and checked against the shared FSS3 test vectors: keys
stay in File Secure Suite 3 desktop. Keys mode stays in this same module
because the private key is itself protected with the password mode
(Argon2id). It is a closed box: it takes bytes, passwords and keys and
returns containers or decrypted content. It contains no user-interface,
network, logging or file-system code, and every cryptographic choice
(algorithms, parameters, randomness) is made here, never by the caller.

Format FSS3, version 1
----------------------
Password mode : Argon2id -> HKDF-SHA-256 -> AES-256-GCM
Keys mode     : X25519 + ML-KEM-1024, universal combiner of
                draft-irtf-cfrg-hybrid-kems-11 (SHA3-256, label
                "FSS3-KEM-v1") -> HKDF-SHA-256 -> AES-256-GCM

Byte layout (big-endian). Every byte before the ciphertext is AES-GCM
associated data.

  common   magic "FSS3" (4) | version 0x01 (1) | mode (1) | suite (1) |
           content type (1)
  password password kind (1) | Argon2id memory KiB (4) | passes (1) |
           lanes (1) | salt (16)
  keys     salt (16) | ML-KEM-1024 ciphertext (1568) |
           X25519 ephemeral public key (32)
  tail     check value (16) | nonce (12)
  body     AES-256-GCM ciphertext + 16-byte tag

Content types: 1 text, 2 file (name + bytes), 3 private key, 4 public key,
5 message (text + 1-5 attached files, from core 2.1.0).

Text form: Base64 of the whole container, either on one line or as an
"armored" block (lines of 76 characters between
-----BEGIN FSS3 MESSAGE----- and -----END FSS3 MESSAGE-----), which can be
found inside a longer text such as a whole e-mail or a quoted reply.

One key for everything: the FSS3 private key (.fss3key) opens files and
messages and also signs in to sites and programs. Authentication (FSS3-AUTH,
from core 2.3.0) is in the last section of this module: the sign-in keys are
derived from the FSS3 key and never saved. Its records ("FSSA") are separate
and do not change the FSS3 container format.

FSS1 and FSS2 files are NOT read here: only File Secure Suite 3 desktop
reads them (read-only), with the legacy engine fss_core_1_1_1.
"""

import base64
import hashlib
import hmac
import math
import re
import secrets
import struct
import time
import unicodedata
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CORE_VERSION = "2.3.0"
FORMAT_VERSION = 1

__all__ = [
    "CORE_VERSION", "FORMAT_VERSION",
    "MODE_PASSWORD", "MODE_KEYS",
    "CONTENT_TEXT", "CONTENT_FILE", "CONTENT_PRIVATE_KEY", "CONTENT_PUBLIC_KEY",
    "CONTENT_MESSAGE", "MAX_MESSAGE_ATTACHMENTS", "MAX_TEXT_SIZE", "MAX_FILE_SIZE",
    "PASSWORD_FREE", "PASSWORD_PASSPHRASE",
    "FSS3Error", "UnsupportedFormatError", "PasswordPolicyError",
    "WrongSecretError", "PrivateKeyPasswordError", "DamagedDataError",
    "GENERATED_CHARACTERS_BITS", "GENERATED_PASSPHRASE_BITS",
    "PasswordEvaluation", "ContainerInfo", "PublicKey", "PrivateKey",
    "generate_characters", "generate_passphrase", "evaluate_password",
    "check_password_policy",
    "encrypt_with_password", "encrypt_with_public_key", "decrypt", "inspect",
    "detect_generation",
    "pack_file", "unpack_file", "safe_file_name", "pack_message", "unpack_message",
    "generate_keypair", "load_private_key", "change_private_key_password",
    "public_key_from_bytes", "public_key_from_text",
    "container_to_text", "container_from_text", "container_to_armor",
    "MESSAGE_BEGIN", "MESSAGE_END",
    "AUTH_VERSION", "AUTH_LOGIN", "AUTH_REGISTER", "AUTH_LIFETIME",
    "AuthError", "AuthPublicKey", "AuthPrivateKey", "PendingAuth",
    "derive_auth_key",
    "generate_decoy_auth_key", "create_auth_challenge", "answer_auth_challenge",
    "auth_response_id", "verify_auth_response",
]

# ---------------------------------------------------------------------------
# Constants (fixed by the format; callers cannot change them)
# ---------------------------------------------------------------------------
MAGIC = b"FSS3"

MODE_PASSWORD = 0x01
MODE_KEYS = 0x02

SUITE_PASSWORD_V1 = 0x01   # Argon2id / HKDF-SHA-256 / AES-256-GCM
SUITE_KEYS_V1 = 0x02       # X25519+ML-KEM-1024 (SHA3-256 combiner) / HKDF-SHA-256 / AES-256-GCM
_SUITE_FOR_MODE = {MODE_PASSWORD: SUITE_PASSWORD_V1, MODE_KEYS: SUITE_KEYS_V1}

CONTENT_TEXT = 0x01         # UTF-8 text
CONTENT_FILE = 0x02         # file name (UTF-8) | 0x00 | file bytes
CONTENT_PRIVATE_KEY = 0x03  # private-key blob; password mode only
CONTENT_PUBLIC_KEY = 0x04   # public-key blob
CONTENT_MESSAGE = 0x05      # text + 1-5 attached files (see pack_message)
_CONTENT_TYPES = (CONTENT_TEXT, CONTENT_FILE, CONTENT_PRIVATE_KEY, CONTENT_PUBLIC_KEY,
                  CONTENT_MESSAGE)

PASSWORD_FREE = 0x01        # used exactly as typed (after Unicode NFC)
PASSWORD_PASSPHRASE = 0x02  # generated passphrase: case/space tolerant
_PASSWORD_KINDS = (PASSWORD_FREE, PASSWORD_PASSPHRASE)

# Argon2id: parameters written by this engine (RFC 9106, second
# recommended option) and the range it accepts when opening a file. The
# range leaves room to raise the defaults later, but a crafted file can ask
# for at most 2x the memory and 2x the passes of the defaults.
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PASSES = 3
ARGON2_LANES = 4
ARGON2_MEMORY_RANGE = (19 * 1024, 128 * 1024)
ARGON2_PASSES_RANGE = (2, 6)
ARGON2_LANES_RANGE = (1, 4)

KEM_LABEL = b"FSS3-KEM-v1"
SALT_SIZE = 16
CHECK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
MLKEM_PUBLIC_SIZE = 1568
MLKEM_CIPHERTEXT_SIZE = 1568
MLKEM_SEED_SIZE = 64
X25519_SIZE = 32

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
PASSPHRASE_WORDS = 6
PASSPHRASE_SEPARATOR = "-"
GENERATED_CHARACTERS_LENGTH = 12
_PRINTABLE_ASCII = "".join(chr(c) for c in range(33, 127))  # 94 symbols

GENERATED_CHARACTERS_BITS = round(GENERATED_CHARACTERS_LENGTH * math.log2(len(_PRINTABLE_ASCII)), 1)

WEAK_BELOW_BITS = 50
STRONG_FROM_BITS = 70

MAX_TEXT_SIZE = 1024 * 1024
MAX_FILE_SIZE = 1024 * 1024 * 1024
MAX_FILE_NAME_BYTES = 255
MAX_MESSAGE_ATTACHMENTS = 5

KEY_BLOB_VERSION = 0x01
PUBLIC_KEY_SIZE = 1 + MLKEM_PUBLIC_SIZE + X25519_SIZE          # 1601
PRIVATE_KEY_SIZE = 1 + MLKEM_SEED_SIZE + X25519_SIZE           # 97
PUBLIC_KEY_PEM_BEGIN = "-----BEGIN FSS3 PUBLIC KEY-----"
PUBLIC_KEY_PEM_END = "-----END FSS3 PUBLIC KEY-----"

_COMMON = struct.Struct(">4sBBBB")      # magic, version, mode, suite, content type
_PASSWORD_BLOCK = struct.Struct(">BIBB")  # kind, memory KiB, passes, lanes
HEADER_SIZE_PASSWORD = _COMMON.size + _PASSWORD_BLOCK.size + SALT_SIZE + CHECK_SIZE + NONCE_SIZE
HEADER_SIZE_KEYS = (_COMMON.size + SALT_SIZE + MLKEM_CIPHERTEXT_SIZE + X25519_SIZE
                    + CHECK_SIZE + NONCE_SIZE)

_MAX_PLAINTEXT = {
    CONTENT_TEXT: MAX_TEXT_SIZE,
    CONTENT_FILE: MAX_FILE_SIZE + MAX_FILE_NAME_BYTES + 1,
    CONTENT_PRIVATE_KEY: PRIVATE_KEY_SIZE,
    CONTENT_PUBLIC_KEY: PUBLIC_KEY_SIZE,
    # text length (4) | text | count (1) | count x [name length (1) | name | size (4) | bytes]
    CONTENT_MESSAGE: (4 + MAX_TEXT_SIZE + 1
                      + MAX_MESSAGE_ATTACHMENTS * (1 + MAX_FILE_NAME_BYTES + 4) + MAX_FILE_SIZE),
}
MAX_CONTAINER_SIZE = HEADER_SIZE_KEYS + max(_MAX_PLAINTEXT.values()) + TAG_SIZE
# Base64 grows by 4/3; armored lines and quoted replies ("> ") add a little more.
MAX_CONTAINER_TEXT_SIZE = (4 * ((MAX_CONTAINER_SIZE + 2) // 3)) * 11 // 10 + 4096
MESSAGE_BEGIN = "-----BEGIN FSS3 MESSAGE-----"
MESSAGE_END = "-----END FSS3 MESSAGE-----"
ARMOR_LINE_LENGTH = 76


# ---------------------------------------------------------------------------
# Errors. Messages are safe to show to the user.
# ---------------------------------------------------------------------------
class FSS3Error(ValueError):
    """Base class of every error raised by this engine."""


class UnsupportedFormatError(FSS3Error):
    """Not an FSS3 container, or a version, mode, suite or parameter this
    engine does not accept. Also raised for malformed or truncated input."""


class PasswordPolicyError(FSS3Error):
    """The password breaks the length rule (12-128 characters) or is not a
    valid generated passphrase when declared as one."""


class WrongSecretError(FSS3Error):
    """The password or private key does not open this container."""


class PrivateKeyPasswordError(FSS3Error):
    """The password of the private-key file is wrong."""


class DamagedDataError(FSS3Error):
    """The container was opened with the right secret but its content is
    damaged or has been altered."""


# ---------------------------------------------------------------------------
# Word list: EFF large word list (Joseph Bonneau, EFF, 2016; CC BY 3.0 US,
# https://www.eff.org/dice) without the four hyphenated words drop-down,
# felt-tip, t-shirt, yo-yo. 7772 words.
# ---------------------------------------------------------------------------
_WORDLIST_TEXT = """\
abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion
abrasive abreast abridge abroad abruptly absence absentee absently absinthe
absolute absolve abstain abstract absurd accent acclaim acclimate accompany
account accuracy accurate accustom acetone achiness aching acid acorn
acquaint acquire acre acrobat acronym acting action activate activator
active activism activist activity actress acts acutely acuteness aeration
aerobics aerosol aerospace afar affair affected affecting affection
affidavit affiliate affirm affix afflicted affluent afford affront aflame
afloat aflutter afoot afraid afterglow afterlife aftermath aftermost
afternoon aged ageless agency agenda agent aggregate aghast agile agility
aging agnostic agonize agonizing agony agreeable agreeably agreed agreeing
agreement aground ahead ahoy aide aids aim ajar alabaster alarm albatross
album alfalfa algebra algorithm alias alibi alienable alienate aliens alike
alive alkaline alkalize almanac almighty almost aloe aloft aloha alone
alongside aloof alphabet alright although altitude alto aluminum alumni
always amaretto amaze amazingly amber ambiance ambiguity ambiguous ambition
ambitious ambulance ambush amendable amendment amends amenity amiable
amicably amid amigo amino amiss ammonia ammonium amnesty amniotic among
amount amperage ample amplifier amplify amply amuck amulet amusable amused
amusement amuser amusing anaconda anaerobic anagram anatomist anatomy anchor
anchovy ancient android anemia anemic aneurism anew angelfish angelic anger
angled angler angles angling angrily angriness anguished angular animal
animate animating animation animator anime animosity ankle annex annotate
announcer annoying annually annuity anointer another answering antacid
antarctic anteater antelope antennae anthem anthill anthology antibody
antics antidote antihero antiquely antiques antiquity antirust antitoxic
antitrust antiviral antivirus antler antonym antsy anvil anybody anyhow
anymore anyone anyplace anything anytime anyway anywhere aorta apache
apostle appealing appear appease appeasing appendage appendix appetite
appetizer applaud applause apple appliance applicant applied apply appointee
appraisal appraiser apprehend approach approval approve apricot april apron
aptitude aptly aqua aqueduct arbitrary arbitrate ardently area arena
arguable arguably argue arise armadillo armband armchair armed armful
armhole arming armless armoire armored armory armrest army aroma arose
around arousal arrange array arrest arrival arrive arrogance arrogant arson
art ascend ascension ascent ascertain ashamed ashen ashes ashy aside askew
asleep asparagus aspect aspirate aspire aspirin astonish astound astride
astrology astronaut astronomy astute atlantic atlas atom atonable atop
atrium atrocious atrophy attach attain attempt attendant attendee attention
attentive attest attic attire attitude attractor attribute atypical auction
audacious audacity audible audibly audience audio audition augmented august
authentic author autism autistic autograph automaker automated automatic
autopilot available avalanche avatar avenge avenging avenue average aversion
avert aviation aviator avid avoid await awaken award aware awhile awkward
awning awoke awry axis babble babbling babied baboon backache backboard
backboned backdrop backed backer backfield backfire backhand backing
backlands backlash backless backlight backlit backlog backpack backpedal
backrest backroom backshift backside backslid backspace backspin backstab
backstage backtalk backtrack backup backward backwash backwater backyard
bacon bacteria bacterium badass badge badland badly badness baffle baffling
bagel bagful baggage bagged baggie bagginess bagging baggy bagpipe baguette
baked bakery bakeshop baking balance balancing balcony balmy balsamic bamboo
banana banish banister banjo bankable bankbook banked banker banking
banknote bankroll banner bannister banshee banter barbecue barbed barbell
barber barcode barge bargraph barista baritone barley barmaid barman barn
barometer barrack barracuda barrel barrette barricade barrier barstool
bartender barterer bash basically basics basil basin basis basket batboy
batch bath baton bats battalion battered battering battery batting battle
bauble bazooka blabber bladder blade blah blame blaming blanching blandness
blank blaspheme blasphemy blast blatancy blatantly blazer blazing bleach
bleak bleep blemish blend bless blighted blimp bling blinked blinker
blinking blinks blip blissful blitz blizzard bloated bloating blob blog
bloomers blooming blooper blot blouse blubber bluff bluish blunderer blunt
blurb blurred blurry blurt blush blustery boaster boastful boasting boat
bobbed bobbing bobble bobcat bobsled bobtail bodacious body bogged boggle
bogus boil bok bolster bolt bonanza bonded bonding bondless boned bonehead
boneless bonelike boney bonfire bonnet bonsai bonus bony boogeyman boogieman
book boondocks booted booth bootie booting bootlace bootleg boots boozy
borax boring borough borrower borrowing boss botanical botanist botany botch
both bottle bottling bottom bounce bouncing bouncy bounding boundless
bountiful bovine boxcar boxer boxing boxlike boxy breach breath breeches
breeching breeder breeding breeze breezy brethren brewery brewing briar
bribe brick bride bridged brigade bright brilliant brim bring brink brisket
briskly briskness bristle brittle broadband broadcast broaden broadly
broadness broadside broadways broiler broiling broken broker bronchial
bronco bronze bronzing brook broom brought browbeat brownnose browse
browsing bruising brunch brunette brunt brush brussels brute brutishly
bubble bubbling bubbly buccaneer bucked bucket buckle buckshot buckskin
bucktooth buckwheat buddhism buddhist budding buddy budget buffalo buffed
buffer buffing buffoon buggy bulb bulge bulginess bulgur bulk bulldog
bulldozer bullfight bullfrog bullhorn bullion bullish bullpen bullring
bullseye bullwhip bully bunch bundle bungee bunion bunkbed bunkhouse
bunkmate bunny bunt busboy bush busily busload bust busybody buzz cabana
cabbage cabbie cabdriver cable caboose cache cackle cacti cactus caddie
caddy cadet cadillac cadmium cage cahoots cake calamari calamity calcium
calculate calculus caliber calibrate calm caloric calorie calzone camcorder
cameo camera camisole camper campfire camping campsite campus canal canary
cancel candied candle candy cane canine canister cannabis canned canning
cannon cannot canola canon canopener canopy canteen canyon capable capably
capacity cape capillary capital capitol capped capricorn capsize capsule
caption captivate captive captivity capture caramel carat caravan carbon
cardboard carded cardiac cardigan cardinal cardstock carefully caregiver
careless caress caretaker cargo caring carless carload carmaker carnage
carnation carnival carnivore carol carpenter carpentry carpool carport
carried carrot carrousel carry cartel cartload carton cartoon cartridge
cartwheel carve carving carwash cascade case cash casing casino casket
cassette casually casualty catacomb catalog catalyst catalyze catapult
cataract catatonic catcall catchable catcher catching catchy caterer
catering catfight catfish cathedral cathouse catlike catnap catnip catsup
cattail cattishly cattle catty catwalk caucasian caucus causal causation
cause causing cauterize caution cautious cavalier cavalry caviar cavity
cedar celery celestial celibacy celibate celtic cement census ceramics
ceremony certainly certainty certified certify cesarean cesspool chafe
chaffing chain chair chalice challenge chamber chamomile champion chance
change channel chant chaos chaperone chaplain chapped chaps chapter
character charbroil charcoal charger charging chariot charity charm charred
charter charting chase chasing chaste chastise chastity chatroom chatter
chatting chatty cheating cheddar cheek cheer cheese cheesy chef chemicals
chemist chemo cherisher cherub chess chest chevron chevy chewable chewer
chewing chewy chief chihuahua childcare childhood childish childless
childlike chili chill chimp chip chirping chirpy chitchat chivalry chive
chloride chlorine choice chokehold choking chomp chooser choosing choosy
chop chosen chowder chowtime chrome chubby chuck chug chummy chump chunk
churn chute cider cilantro cinch cinema cinnamon circle circling circular
circulate circus citable citadel citation citizen citric citrus city civic
civil clad claim clambake clammy clamor clamp clamshell clang clanking
clapped clapper clapping clarify clarinet clarity clash clasp class clatter
clause clavicle claw clay clean clear cleat cleaver cleft clench clergyman
clerical clerk clever clicker client climate climatic cling clinic clinking
clip clique cloak clobber clock clone cloning closable closure clothes
clothing cloud clover clubbed clubbing clubhouse clump clumsily clumsy
clunky clustered clutch clutter coach coagulant coastal coaster coasting
coastland coastline coat coauthor cobalt cobbler cobweb cocoa coconut cod
coeditor coerce coexist coffee cofounder cognition cognitive cogwheel
coherence coherent cohesive coil coke cola cold coleslaw coliseum collage
collapse collar collected collector collide collie collision colonial
colonist colonize colony colossal colt coma come comfort comfy comic coming
comma commence commend comment commerce commode commodity commodore common
commotion commute commuting compacted compacter compactly compactor
companion company compare compel compile comply component composed composer
composite compost composure compound compress comprised computer computing
comrade concave conceal conceded concept concerned concert conch concierge
concise conclude concrete concur condense condiment condition condone
conducive conductor conduit cone confess confetti confidant confident
confider confiding configure confined confining confirm conflict conform
confound confront confused confusing confusion congenial congested congrats
congress conical conjoined conjure conjuror connected connector consensus
consent console consoling consonant constable constant constrain constrict
construct consult consumer consuming contact container contempt contend
contented contently contents contest context contort contour contrite
control contusion convene convent copartner cope copied copier copilot
coping copious copper copy coral cork cornball cornbread corncob cornea
corned corner cornfield cornflake cornhusk cornmeal cornstalk corny coronary
coroner corporal corporate corral correct corridor corrode corroding
corrosive corsage corset cortex cosigner cosmetics cosmic cosmos cosponsor
cost cottage cotton couch cough could countable countdown counting countless
country county courier covenant cover coveted coveting coyness cozily
coziness cozy crabbing crabgrass crablike crabmeat cradle cradling crafter
craftily craftsman craftwork crafty cramp cranberry crane cranial cranium
crank crate crave craving crawfish crawlers crawling crayfish crayon crazed
crazily craziness crazy creamed creamer creamlike crease creasing creatable
create creation creative creature credible credibly credit creed creme
creole crepe crept crescent crested cresting crestless crevice crewless
crewman crewmate crib cricket cried crier crimp crimson cringe cringing
crinkle crinkly crisped crisping crisply crispness crispy criteria critter
croak crock crook croon crop cross crouch crouton crowbar crowd crown
crucial crudely crudeness cruelly cruelness cruelty crumb crummiest crummy
crumpet crumpled cruncher crunching crunchy crusader crushable crushed
crusher crushing crust crux crying cryptic crystal cubbyhole cube cubical
cubicle cucumber cuddle cuddly cufflink culinary culminate culpable culprit
cultivate cultural culture cupbearer cupcake cupid cupped cupping curable
curator curdle cure curfew curing curled curler curliness curling curly
curry curse cursive cursor curtain curtly curtsy curvature curve curvy cushy
cusp cussed custard custodian custody customary customer customize customs
cut cycle cyclic cycling cyclist cylinder cymbal cytoplasm cytoplast dab dad
daffodil dagger daily daintily dainty dairy daisy dallying dance dancing
dandelion dander dandruff dandy danger dangle dangling daredevil dares
daringly darkened darkening darkish darkness darkroom darling darn dart
darwinism dash dastardly data datebook dating daughter daunting dawdler dawn
daybed daybreak daycare daydream daylight daylong dayroom daytime dazzler
dazzling deacon deafening deafness dealer dealing dealmaker dealt dean
debatable debate debating debit debrief debtless debtor debug debunk decade
decaf decal decathlon decay deceased deceit deceiver deceiving december
decency decent deception deceptive decibel decidable decimal decimeter
decipher deck declared decline decode decompose decorated decorator decoy
decrease decree dedicate dedicator deduce deduct deed deem deepen deeply
deepness deface defacing defame default defeat defection defective defendant
defender defense defensive deferral deferred defiance defiant defile
defiling define definite deflate deflation deflator deflected deflector
defog deforest defraud defrost deftly defuse defy degraded degrading
degrease degree dehydrate deity dejected delay delegate delegator delete
deletion delicacy delicate delicious delighted delirious delirium deliverer
delivery delouse delta deluge delusion deluxe demanding demeaning demeanor
demise democracy democrat demote demotion demystify denatured deniable
denial denim denote dense density dental dentist denture deny deodorant
deodorize departed departure depict deplete depletion deplored deploy deport
depose depraved depravity deprecate depress deprive depth deputize deputy
derail deranged derby derived desecrate deserve deserving designate designed
designer designing deskbound desktop deskwork desolate despair despise
despite destiny destitute destruct detached detail detection detective
detector detention detergent detest detonate detonator detoxify detract
deuce devalue deviancy deviant deviate deviation deviator device devious
devotedly devotee devotion devourer devouring devoutly dexterity dexterous
diabetes diabetic diabolic diagnoses diagnosis diagram dial diameter diaper
diaphragm diary dice dicing dictate dictation dictator difficult diffused
diffuser diffusion diffusive dig dilation diligence diligent dill dilute
dime diminish dimly dimmed dimmer dimness dimple diner dingbat dinghy
dinginess dingo dingy dining dinner diocese dioxide diploma dipped dipper
dipping directed direction directive directly directory direness dirtiness
disabled disagree disallow disarm disarray disaster disband disbelief
disburse discard discern discharge disclose discolor discount discourse
discover discuss disdain disengage disfigure disgrace dish disinfect disjoin
disk dislike disliking dislocate dislodge disloyal dismantle dismay dismiss
dismount disobey disorder disown disparate disparity dispatch dispense
dispersal dispersed disperser displace display displease disposal dispose
disprove dispute disregard disrupt dissuade distance distant distaste
distill distinct distort distract distress district distrust ditch ditto
ditzy dividable divided dividend dividers dividing divinely diving divinity
divisible divisibly division divisive divorcee dizziness dizzy doable docile
dock doctrine document dodge dodgy doily doing dole dollar dollhouse dollop
dolly dolphin domain domelike domestic dominion dominoes donated donation
donator donor donut doodle doorbell doorframe doorknob doorman doormat
doornail doorpost doorstep doorstop doorway doozy dork dormitory dorsal
dosage dose dotted doubling douche dove down dowry doze drab dragging
dragonfly dragonish dragster drainable drainage drained drainer drainpipe
dramatic dramatize drank drapery drastic draw dreaded dreadful dreadlock
dreamboat dreamily dreamland dreamless dreamlike dreamt dreamy drearily
dreary drench dress drew dribble dried drier drift driller drilling
drinkable drinking dripping drippy drivable driven driver driveway driving
drizzle drizzly drone drool droop dropbox dropkick droplet dropout dropper
drove drown drowsily drudge drum dry dubbed dubiously duchess duckbill
ducking duckling ducktail ducky duct dude duffel dugout duh duke duller
dullness duly dumping dumpling dumpster duo dupe duplex duplicate duplicity
durable durably duration duress during dusk dust dutiful duty duvet dwarf
dweeb dwelled dweller dwelling dwindle dwindling dynamic dynamite dynasty
dyslexia dyslexic each eagle earache eardrum earflap earful earlobe early
earmark earmuff earphone earpiece earplugs earring earshot earthen earthlike
earthling earthly earthworm earthy earwig easeful easel easiest easily
easiness easing eastbound eastcoast easter eastward eatable eaten eatery
eating eats ebay ebony ebook ecard eccentric echo eclair eclipse ecologist
ecology economic economist economy ecosphere ecosystem edge edginess edging
edgy edition editor educated education educator eel effective effects
efficient effort eggbeater egging eggnog eggplant eggshell egomaniac egotism
egotistic either eject elaborate elastic elated elbow eldercare elderly
eldest electable election elective elephant elevate elevating elevation
elevator eleven elf eligible eligibly eliminate elite elitism elixir elk
ellipse elliptic elm elongated elope eloquence eloquent elsewhere elude
elusive elves email embargo embark embassy embattled embellish ember
embezzle emblaze emblem embody embolism emboss embroider emcee emerald
emergency emission emit emote emoticon emotion empathic empathy emperor
emphases emphasis emphasize emphatic empirical employed employee employer
emporium empower emptier emptiness empty emu enable enactment enamel
enchanted enchilada encircle enclose enclosure encode encore encounter
encourage encroach encrust encrypt endanger endeared endearing ended ending
endless endnote endocrine endorphin endorse endowment endpoint endurable
endurance enduring energetic energize energy enforced enforcer engaged
engaging engine engorge engraved engraver engraving engross engulf enhance
enigmatic enjoyable enjoyably enjoyer enjoying enjoyment enlarged enlarging
enlighten enlisted enquirer enrage enrich enroll enslave ensnare ensure
entail entangled entering entertain enticing entire entitle entity entomb
entourage entrap entree entrench entrust entryway entwine enunciate envelope
enviable enviably envious envision envoy envy enzyme epic epidemic epidermal
epidermis epidural epilepsy epileptic epilogue epiphany episode equal equate
equation equator equinox equipment equity equivocal eradicate erasable
erased eraser erasure ergonomic errand errant erratic error erupt escalate
escalator escapable escapade escapist escargot eskimo esophagus espionage
espresso esquire essay essence essential establish estate esteemed estimate
estimator estranged estrogen etching eternal eternity ethanol ether
ethically ethics euphemism evacuate evacuee evade evaluate evaluator
evaporate evasion evasive even everglade evergreen everybody everyday
everyone evict evidence evident evil evoke evolution evolve exact exalted
example excavate excavator exceeding exception excess exchange excitable
exciting exclaim exclude excluding exclusion exclusive excretion excretory
excursion excusable excusably excuse exemplary exemplify exemption exerciser
exert exes exfoliate exhale exhaust exhume exile existing exit exodus
exonerate exorcism exorcist expand expanse expansion expansive expectant
expedited expediter expel expend expenses expensive expert expire expiring
explain expletive explicit explode exploit explore exploring exponent
exporter exposable expose exposure express expulsion exquisite extended
extending extent extenuate exterior external extinct extortion extradite
extras extrovert extrude extruding exuberant fable fabric fabulous facebook
facecloth facedown faceless facelift faceplate faceted facial facility
facing facsimile faction factoid factor factsheet factual faculty fade
fading failing falcon fall false falsify fame familiar family famine
famished fanatic fancied fanciness fancy fanfare fang fanning fantasize
fantastic fantasy fascism fastball faster fasting fastness faucet favorable
favorably favored favoring favorite fax feast federal fedora feeble feed
feel feisty feline feminine feminism feminist feminize femur fence fencing
fender ferment fernlike ferocious ferocity ferret ferris ferry fervor fester
festival festive festivity fetal fetch fever fiber fiction fiddle fiddling
fidelity fidgeting fidgety fifteen fifth fiftieth fifty figment figure
figurine filing filled filler filling film filter filth filtrate finale
finalist finalize finally finance financial finch fineness finer finicky
finished finisher finishing finite finless finlike fiscally fit five flaccid
flagman flagpole flagship flagstick flagstone flail flakily flaky flame
flammable flanked flanking flannels flap flaring flashback flashbulb
flashcard flashily flashing flashy flask flatbed flatfoot flatly flatness
flatten flattered flatterer flattery flattop flatware flatworm flavored
flavorful flavoring flaxseed fled fleshed fleshy flick flier flight flinch
fling flint flip flirt float flock flogging flop floral florist floss
flounder flyable flyaway flyer flying flyover flypaper foam foe fog foil
folic folk follicle follow fondling fondly fondness fondue font food fool
footage football footbath footboard footer footgear foothill foothold
footing footless footman footnote footpad footpath footprint footrest
footsie footsore footwear footwork fossil foster founder founding fountain
fox foyer fraction fracture fragile fragility fragment fragrance fragrant
frail frame framing frantic fraternal frayed fraying frays freckled freckles
freebase freebee freebie freedom freefall freehand freeing freeload freely
freemason freeness freestyle freeware freeway freewill freezable freezing
freight french frenzied frenzy frequency frequent fresh fretful fretted
friction friday fridge fried friend frighten frightful frigidity frigidly
frill fringe frisbee frisk fritter frivolous frolic from front frostbite
frosted frostily frosting frostlike frosty froth frown frozen fructose
frugality frugally fruit frustrate frying gab gaffe gag gainfully gaining
gains gala gallantly galleria gallery galley gallon gallows gallstone galore
galvanize gambling game gaming gamma gander gangly gangrene gangway gap
garage garbage garden gargle garland garlic garment garnet garnish garter
gas gatherer gathering gating gauging gauntlet gauze gave gawk gazing gear
gecko geek geiger gem gender generic generous genetics genre gentile
gentleman gently gents geography geologic geologist geology geometric
geometry geranium gerbil geriatric germicide germinate germless germproof
gestate gestation gesture getaway getting getup giant gibberish giblet
giddily giddiness giddy gift gigabyte gigahertz gigantic giggle giggling
giggly gigolo gilled gills gimmick girdle giveaway given giver giving gizmo
gizzard glacial glacier glade gladiator gladly glamorous glamour glance
glancing glandular glare glaring glass glaucoma glazing gleaming gleeful
glider gliding glimmer glimpse glisten glitch glitter glitzy gloater
gloating gloomily gloomy glorified glorifier glorify glorious glory gloss
glove glowing glowworm glucose glue gluten glutinous glutton gnarly gnat
goal goatskin goes goggles going goldfish goldmine goldsmith golf goliath
gonad gondola gone gong good gooey goofball goofiness goofy google goon
gopher gore gorged gorgeous gory gosling gossip gothic gotten gout gown grab
graceful graceless gracious gradation graded grader gradient grading
gradually graduate graffiti grafted grafting grain granddad grandkid grandly
grandma grandpa grandson granite granny granola grant granular grape graph
grapple grappling grasp grass gratified gratify grating gratitude gratuity
gravel graveness graves graveyard gravitate gravity gravy gray grazing
greasily greedily greedless greedy green greeter greeting grew greyhound
grid grief grievance grieving grievous grill grimace grimacing grime
griminess grimy grinch grinning grip gristle grit groggily groggy groin
groom groove grooving groovy grope ground grouped grout grove grower growing
growl grub grudge grudging grueling gruffly grumble grumbling grumbly
grumpily grunge grunt guacamole guidable guidance guide guiding guileless
guise gulf gullible gully gulp gumball gumdrop gumminess gumming gummy
gurgle gurgling guru gush gusto gusty gutless guts gutter guy guzzler
gyration habitable habitant habitat habitual hacked hacker hacking hacksaw
had haggler haiku half halogen halt halved halves hamburger hamlet hammock
hamper hamster hamstring handbag handball handbook handbrake handcart
handclap handclasp handcraft handcuff handed handful handgrip handgun
handheld handiness handiwork handlebar handled handler handling handmade
handoff handpick handprint handrail handsaw handset handsfree handshake
handstand handwash handwork handwoven handwrite handyman hangnail hangout
hangover hangup hankering hankie hanky haphazard happening happier happiest
happily happiness happy harbor hardcopy hardcore hardcover harddisk hardened
hardener hardening hardhat hardhead hardiness hardly hardness hardship
hardware hardwired hardwood hardy harmful harmless harmonica harmonics
harmonize harmony harness harpist harsh harvest hash hassle haste hastily
hastiness hasty hatbox hatchback hatchery hatchet hatching hatchling hate
hatless hatred haunt haven hazard hazelnut hazily haziness hazing hazy
headache headband headboard headcount headdress headed header headfirst
headgear heading headlamp headless headlock headphone headpiece headrest
headroom headscarf headset headsman headstand headstone headway headwear
heap heat heave heavily heaviness heaving hedge hedging heftiness hefty
helium helmet helper helpful helping helpless helpline hemlock hemstitch
hence henchman henna herald herbal herbicide herbs heritage hermit heroics
heroism herring herself hertz hesitancy hesitant hesitate hexagon hexagram
hubcap huddle huddling huff hug hula hulk hull human humble humbling humbly
humid humiliate humility humming hummus humongous humorist humorless
humorous humpback humped humvee hunchback hundredth hunger hungrily hungry
hunk hunter hunting huntress huntsman hurdle hurled hurler hurling hurray
hurricane hurried hurry hurt husband hush husked huskiness hut hybrid
hydrant hydrated hydration hydrogen hydroxide hyperlink hypertext hyphen
hypnoses hypnosis hypnotic hypnotism hypnotist hypnotize hypocrisy hypocrite
ibuprofen ice iciness icing icky icon icy idealism idealist idealize ideally
idealness identical identify identity ideology idiocy idiom idly igloo
ignition ignore iguana illicitly illusion illusive image imaginary imagines
imaging imbecile imitate imitation immature immerse immersion imminent
immobile immodest immorally immortal immovable immovably immunity immunize
impaired impale impart impatient impeach impeding impending imperfect
imperial impish implant implement implicate implicit implode implosion
implosive imply impolite important importer impose imposing impotence
impotency impotent impound imprecise imprint imprison impromptu improper
improve improving improvise imprudent impulse impulsive impure impurity
iodine iodize ion ipad iphone ipod irate irk iron irregular irrigate
irritable irritably irritant irritate islamic islamist isolated isolating
isolation isotope issue issuing italicize italics item itinerary itunes
ivory ivy jab jackal jacket jackknife jackpot jailbird jailbreak jailer
jailhouse jalapeno jam janitor january jargon jarring jasmine jaundice jaunt
java jawed jawless jawline jaws jaybird jaywalker jazz jeep jeeringly
jellied jelly jersey jester jet jiffy jigsaw jimmy jingle jingling jinx
jitters jittery job jockey jockstrap jogger jogging john joining jokester
jokingly jolliness jolly jolt jot jovial joyfully joylessly joyous joyride
joystick jubilance jubilant judge judgingly judicial judiciary judo juggle
juggling jugular juice juiciness juicy jujitsu jukebox july jumble jumbo
jump junction juncture june junior juniper junkie junkman junkyard jurist
juror jury justice justifier justify justly justness juvenile kabob kangaroo
karaoke karate karma kebab keenly keenness keep keg kelp kennel kept
kerchief kerosene kettle kick kiln kilobyte kilogram kilometer kilowatt kilt
kimono kindle kindling kindly kindness kindred kinetic kinfolk king kinship
kinsman kinswoman kissable kisser kissing kitchen kite kitten kitty kiwi
kleenex knapsack knee knelt knickers knoll koala kooky kosher krypton kudos
kung labored laborer laboring laborious labrador ladder ladies ladle ladybug
ladylike lagged lagging lagoon lair lake lance landed landfall landfill
landing landlady landless landline landlord landmark landmass landmine
landowner landscape landside landslide language lankiness lanky lantern
lapdog lapel lapped lapping laptop lard large lark lash lasso last latch
late lather latitude latrine latter latticed launch launder laundry laurel
lavender lavish laxative lazily laziness lazy lecturer left legacy legal
legend legged leggings legible legibly legislate lego legroom legume
legwarmer legwork lemon lend length lens lent leotard lesser letdown
lethargic lethargy letter lettuce level leverage levers levitate levitator
liability liable liberty librarian library licking licorice lid life lifter
lifting liftoff ligament likely likeness likewise liking lilac lilly lily
limb limeade limelight limes limit limping limpness line lingo linguini
linguist lining linked linoleum linseed lint lion lip liquefy liqueur liquid
lisp list litigate litigator litmus litter little livable lived lively liver
livestock lividly living lizard lubricant lubricate lucid luckily luckiness
luckless lucrative ludicrous lugged lukewarm lullaby lumber luminance
luminous lumpiness lumping lumpish lunacy lunar lunchbox luncheon lunchroom
lunchtime lung lurch lure luridness lurk lushly lushness luster lustfully
lustily lustiness lustrous lusty luxurious luxury lying lyrically lyricism
lyricist lyrics macarena macaroni macaw mace machine machinist magazine
magenta maggot magical magician magma magnesium magnetic magnetism magnetize
magnifier magnify magnitude magnolia mahogany maimed majestic majesty
majorette majority makeover maker makeshift making malformed malt mama
mammal mammary mammogram manager managing manatee mandarin mandate mandatory
mandolin manger mangle mango mangy manhandle manhole manhood manhunt
manicotti manicure manifesto manila mankind manlike manliness manly manmade
manned mannish manor manpower mantis mantra manual many map marathon
marauding marbled marbles marbling march mardi margarine margarita margin
marigold marina marine marital maritime marlin marmalade maroon married
marrow marry marshland marshy marsupial marvelous marxism mascot masculine
mashed mashing massager masses massive mastiff matador matchbook matchbox
matcher matching matchless material maternal maternity math mating matriarch
matrimony matrix matron matted matter maturely maturing maturity mauve
maverick maximize maximum maybe mayday mayflower moaner moaning mobile
mobility mobilize mobster mocha mocker mockup modified modify modular
modulator module moisten moistness moisture molar molasses mold molecular
molecule molehill mollusk mom monastery monday monetary monetize moneybags
moneyless moneywise mongoose mongrel monitor monkhood monogamy monogram
monologue monopoly monorail monotone monotype monoxide monsieur monsoon
monstrous monthly monument moocher moodiness moody mooing moonbeam mooned
moonlight moonlike moonlit moonrise moonscape moonshine moonstone moonwalk
mop morale morality morally morbidity morbidly morphine morphing morse
mortality mortally mortician mortified mortify mortuary mosaic mossy most
mothball mothproof motion motivate motivator motive motocross motor motto
mountable mountain mounted mounting mourner mournful mouse mousiness
moustache mousy mouth movable move movie moving mower mowing much muck mud
mug mulberry mulch mule mulled mullets multiple multiply multitask multitude
mumble mumbling mumbo mummified mummify mummy mumps munchkin mundane
municipal muppet mural murkiness murky murmuring muscular museum mushily
mushiness mushroom mushy music musket muskiness musky mustang mustard muster
mustiness musty mutable mutate mutation mute mutilated mutilator mutiny mutt
mutual muzzle myself myspace mystified mystify myth nacho nag nail name
naming nanny nanometer nape napkin napped napping nappy narrow nastily
nastiness national native nativity natural nature naturist nautical navigate
navigator navy nearby nearest nearly nearness neatly neatness nebula
nebulizer nectar negate negation negative neglector negligee negligent
negotiate nemeses nemesis neon nephew nerd nervous nervy nest net neurology
neuron neurosis neurotic neuter neutron never next nibble nickname nicotine
niece nifty nimble nimbly nineteen ninetieth ninja nintendo ninth nuclear
nuclei nucleus nugget nullify number numbing numbly numbness numeral
numerate numerator numeric numerous nuptials nursery nursing nurture nutcase
nutlike nutmeg nutrient nutshell nuttiness nutty nuzzle nylon oaf oak oasis
oat obedience obedient obituary object obligate obliged oblivion oblivious
oblong obnoxious oboe obscure obscurity observant observer observing
obsessed obsession obsessive obsolete obstacle obstinate obstruct obtain
obtrusive obtuse obvious occultist occupancy occupant occupier occupy ocean
ocelot octagon octane october octopus ogle oil oink ointment okay old olive
olympics omega omen ominous omission omit omnivore onboard oncoming ongoing
onion online onlooker only onscreen onset onshore onslaught onstage onto
onward onyx oops ooze oozy opacity opal open operable operate operating
operation operative operator opium opossum opponent oppose opposing opposite
oppressed oppressor opt opulently osmosis other otter ouch ought ounce
outage outback outbid outboard outbound outbreak outburst outcast outclass
outcome outdated outdoors outer outfield outfit outflank outgoing outgrow
outhouse outing outlast outlet outline outlook outlying outmatch outmost
outnumber outplayed outpost outpour output outrage outrank outreach outright
outscore outsell outshine outshoot outsider outskirts outsmart outsource
outspoken outtakes outthink outward outweigh outwit oval ovary oven overact
overall overarch overbid overbill overbite overblown overboard overbook
overbuilt overcast overcoat overcome overcook overcrowd overdraft overdrawn
overdress overdrive overdue overeager overeater overexert overfed overfeed
overfill overflow overfull overgrown overhand overhang overhaul overhead
overhear overheat overhung overjoyed overkill overlabor overlaid overlap
overlay overload overlook overlord overlying overnight overpass overpay
overplant overplay overpower overprice overrate overreach overreact override
overripe overrule overrun overshoot overshot oversight oversized oversleep
oversold overspend overstate overstay overstep overstock overstuff oversweet
overtake overthrow overtime overtly overtone overture overturn overuse
overvalue overview overwrite owl oxford oxidant oxidation oxidize oxidizing
oxygen oxymoron oyster ozone paced pacemaker pacific pacifier pacifism
pacifist pacify padded padding paddle paddling padlock pagan pager paging
pajamas palace palatable palm palpable palpitate paltry pampered pamperer
pampers pamphlet panama pancake pancreas panda pandemic pang panhandle panic
panning panorama panoramic panther pantomime pantry pants pantyhose
paparazzi papaya paper paprika papyrus parabola parachute parade paradox
paragraph parakeet paralegal paralyses paralysis paralyze paramedic
parameter paramount parasail parasite parasitic parcel parched parchment
pardon parish parka parking parkway parlor parmesan parole parrot parsley
parsnip partake parted parting partition partly partner partridge party
passable passably passage passcode passenger passerby passing passion
passive passivism passover passport password pasta pasted pastel pastime
pastor pastrami pasture pasty patchwork patchy paternal paternity path
patience patient patio patriarch patriot patrol patronage patronize pauper
pavement paver pavestone pavilion paving pawing payable payback paycheck
payday payee payer paying payment payphone payroll pebble pebbly pecan
pectin peculiar peddling pediatric pedicure pedigree pedometer pegboard
pelican pellet pelt pelvis penalize penalty pencil pendant pending penholder
penknife pennant penniless penny penpal pension pentagon pentagram pep
perceive percent perch percolate perennial perfected perfectly perfume
periscope perish perjurer perjury perkiness perky perm peroxide perpetual
perplexed persecute persevere persuaded persuader pesky peso pessimism
pessimist pester pesticide petal petite petition petri petroleum petted
petticoat pettiness petty petunia phantom phobia phoenix phonebook phoney
phonics phoniness phony phosphate photo phrase phrasing placard placate
placidly plank planner plant plasma plaster plastic plated platform plating
platinum platonic platter platypus plausible plausibly playable playback
player playful playgroup playhouse playing playlist playmaker playmate
playoff playpen playroom playset plaything playtime plaza pleading pleat
pledge plentiful plenty plethora plexiglas pliable plod plop plot plow ploy
pluck plug plunder plunging plural plus plutonium plywood poach pod poem
poet pogo pointed pointer pointing pointless pointy poise poison poker
poking polar police policy polio polish politely polka polo polyester
polygon polygraph polymer poncho pond pony popcorn pope poplar popper poppy
popsicle populace popular populate porcupine pork porous porridge portable
portal portfolio porthole portion portly portside poser posh posing possible
possibly possum postage postal postbox postcard posted poster posting
postnasal posture postwar pouch pounce pouncing pound pouring pout powdered
powdering powdery power powwow pox praising prance prancing pranker prankish
prankster prayer praying preacher preaching preachy preamble precinct
precise precision precook precut predator predefine predict preface prefix
preflight preformed pregame pregnancy pregnant preheated prelaunch prelaw
prelude premiere premises premium prenatal preoccupy preorder prepaid prepay
preplan preppy preschool prescribe preseason preset preshow president
presoak press presume presuming preteen pretended pretender pretense pretext
pretty pretzel prevail prevalent prevent preview previous prewar prewashed
prideful pried primal primarily primary primate primer primp princess print
prior prism prison prissy pristine privacy private privatize prize proactive
probable probably probation probe probing probiotic problem procedure
process proclaim procreate procurer prodigal prodigy produce product profane
profanity professed professor profile profound profusely progeny prognosis
program progress projector prologue prolonged promenade prominent promoter
promotion prompter promptly prone prong pronounce pronto proofing proofread
proofs propeller properly property proponent proposal propose props prorate
protector protegee proton prototype protozoan protract protrude proud
provable proved proven provided provider providing province proving provoke
provoking provolone prowess prowler prowling proximity proxy prozac prude
prudishly prune pruning pry psychic public publisher pucker pueblo pug pull
pulmonary pulp pulsate pulse pulverize puma pumice pummel punch punctual
punctuate punctured pungent punisher punk pupil puppet puppy purchase
pureblood purebred purely pureness purgatory purge purging purifier purify
purist puritan purity purple purplish purposely purr purse pursuable
pursuant pursuit purveyor pushcart pushchair pusher pushiness pushing
pushover pushpin pushup pushy putdown putt puzzle puzzling pyramid pyromania
python quack quadrant quail quaintly quake quaking qualified qualifier
qualify quality qualm quantum quarrel quarry quartered quarterly quarters
quartet quench query quicken quickly quickness quicksand quickstep quiet
quill quilt quintet quintuple quirk quit quiver quizzical quotable quotation
quote rabid race racing racism rack racoon radar radial radiance radiantly
radiated radiation radiator radio radish raffle raft rage ragged raging
ragweed raider railcar railing railroad railway raisin rake raking rally
ramble rambling ramp ramrod ranch rancidity random ranged ranger ranging
ranked ranking ransack ranting rants rare rarity rascal rash rasping ravage
raven ravine raving ravioli ravishing reabsorb reach reacquire reaction
reactive reactor reaffirm ream reanalyze reappear reapply reappoint
reapprove rearrange rearview reason reassign reassure reattach reawake
rebalance rebate rebel rebirth reboot reborn rebound rebuff rebuild rebuilt
reburial rebuttal recall recant recapture recast recede recent recess
recharger recipient recital recite reckless reclaim recliner reclining
recluse reclusive recognize recoil recollect recolor reconcile reconfirm
reconvene recopy record recount recoup recovery recreate rectal rectangle
rectified rectify recycled recycler recycling reemerge reenact reenter
reentry reexamine referable referee reference refill refinance refined
refinery refining refinish reflected reflector reflex reflux refocus refold
reforest reformat reformed reformer reformist refract refrain refreeze
refresh refried refueling refund refurbish refurnish refusal refuse refusing
refutable refute regain regalia regally reggae regime region register
registrar registry regress regretful regroup regular regulate regulator
rehab reheat rehire rehydrate reimburse reissue reiterate rejoice rejoicing
rejoin rekindle relapse relapsing relatable related relation relative relax
relay relearn release relenting reliable reliably reliance reliant relic
relieve relieving relight relish relive reload relocate relock reluctant
rely remake remark remarry rematch remedial remedy remember reminder
remindful remission remix remnant remodeler remold remorse remote removable
removal removed remover removing rename renderer rendering rendition
renegade renewable renewably renewal renewed renounce renovate renovator
rentable rental rented renter reoccupy reoccur reopen reorder repackage
repacking repaint repair repave repaying repayment repeal repeated repeater
repent rephrase replace replay replica reply reporter repose repossess
repost repressed reprimand reprint reprise reproach reprocess reproduce
reprogram reps reptile reptilian repugnant repulsion repulsive repurpose
reputable reputably request require requisite reroute rerun resale resample
rescuer reseal research reselect reseller resemble resend resent reset
reshape reshoot reshuffle residence residency resident residual residue
resigned resilient resistant resisting resize resolute resolved resonant
resonate resort resource respect resubmit result resume resupply resurface
resurrect retail retainer retaining retake retaliate retention rethink
retinal retired retiree retiring retold retool retorted retouch retrace
retract retrain retread retreat retrial retrieval retriever retry return
retying retype reunion reunite reusable reuse reveal reveler revenge revenue
reverb revered reverence reverend reversal reverse reversing reversion
revert revisable revise revision revisit revivable revival reviver reviving
revocable revoke revolt revolver revolving reward rewash rewind rewire
reword rework rewrap rewrite rhyme ribbon ribcage rice riches richly
richness rickety ricotta riddance ridden ride riding rifling rift rigging
rigid rigor rimless rimmed rind rink rinse rinsing riot ripcord ripeness
ripening ripping ripple rippling riptide rise rising risk risotto ritalin
ritzy rival riverbank riverbed riverboat riverside riveter riveting roamer
roaming roast robbing robe robin robotics robust rockband rocker rocket
rockfish rockiness rocking rocklike rockslide rockstar rocky rogue roman
romp rope roping roster rosy rotten rotting rotunda roulette rounding
roundish roundness roundup roundworm routine routing rover roving royal
rubbed rubber rubbing rubble rubdown ruby ruckus rudder rug ruined rule
rumble rumbling rummage rumor runaround rundown runner running runny runt
runway rupture rural ruse rush rust rut sabbath sabotage sacrament sacred
sacrifice sadden saddlebag saddled saddling sadly sadness safari safeguard
safehouse safely safeness saffron saga sage sagging saggy said saint sake
salad salami salaried salary saline salon saloon salsa salt salutary salute
salvage salvaging salvation same sample sampling sanction sanctity sanctuary
sandal sandbag sandbank sandbar sandblast sandbox sanded sandfish sanding
sandlot sandpaper sandpit sandstone sandstorm sandworm sandy sanitary
sanitizer sank santa sapling sappiness sappy sarcasm sarcastic sardine sash
sasquatch sassy satchel satiable satin satirical satisfied satisfy saturate
saturday sauciness saucy sauna savage savanna saved savings savior savor
saxophone say scabbed scabby scalded scalding scale scaling scallion scallop
scalping scam scandal scanner scanning scant scapegoat scarce scarcity
scarecrow scared scarf scarily scariness scarring scary scavenger scenic
schedule schematic scheme scheming schilling schnapps scholar science
scientist scion scoff scolding scone scoop scooter scope scorch scorebook
scorecard scored scoreless scorer scoring scorn scorpion scotch scoundrel
scoured scouring scouting scouts scowling scrabble scraggly scrambled
scrambler scrap scratch scrawny screen scribble scribe scribing scrimmage
script scroll scrooge scrounger scrubbed scrubber scruffy scrunch scrutiny
scuba scuff sculptor sculpture scurvy scuttle secluded secluding seclusion
second secrecy secret sectional sector secular securely security sedan
sedate sedation sedative sediment seduce seducing segment seismic seizing
seldom selected selection selective selector self seltzer semantic semester
semicolon semifinal seminar semisoft semisweet senate senator send senior
senorita sensation sensitive sensitize sensually sensuous sepia september
septic septum sequel sequence sequester series sermon serotonin serpent
serrated serve service serving sesame sessions setback setting settle
settling setup sevenfold seventeen seventh seventy severity shabby shack
shaded shadily shadiness shading shadow shady shaft shakable shakily
shakiness shaking shaky shale shallot shallow shame shampoo shamrock shank
shanty shape shaping share sharpener sharper sharpie sharply sharpness shawl
sheath shed sheep sheet shelf shell shelter shelve shelving sherry shield
shifter shifting shiftless shifty shimmer shimmy shindig shine shingle
shininess shining shiny ship shirt shivering shock shone shoplift shopper
shopping shoptalk shore shortage shortcake shortcut shorten shorter
shorthand shortlist shortly shortness shorts shortwave shorty shout shove
showbiz showcase showdown shower showgirl showing showman shown showoff
showpiece showplace showroom showy shrank shrapnel shredder shredding
shrewdly shriek shrill shrimp shrine shrink shrivel shrouded shrubbery
shrubs shrug shrunk shucking shudder shuffle shuffling shun shush shut shy
siamese siberian sibling siding sierra siesta sift sighing silenced silencer
silent silica silicon silk silliness silly silo silt silver similarly simile
simmering simple simplify simply sincere sincerity singer singing single
singular sinister sinless sinner sinuous sip siren sister sitcom sitter
sitting situated situation sixfold sixteen sixth sixties sixtieth sixtyfold
sizable sizably size sizing sizzle sizzling skater skating skedaddle
skeletal skeleton skeptic sketch skewed skewer skid skied skier skies skiing
skilled skillet skillful skimmed skimmer skimming skimpily skincare skinhead
skinless skinning skinny skintight skipper skipping skirmish skirt skittle
skydiver skylight skyline skype skyrocket skyward slab slacked slacker
slacking slackness slacks slain slam slander slang slapping slapstick
slashed slashing slate slather slaw sled sleek sleep sleet sleeve slept
sliceable sliced slicer slicing slick slider slideshow sliding slighted
slighting slightly slimness slimy slinging slingshot slinky slip slit sliver
slobbery slogan sloped sloping sloppily sloppy slot slouching slouchy sludge
slug slum slurp slush sly small smartly smartness smasher smashing smashup
smell smelting smile smilingly smirk smite smith smitten smock smog smoked
smokeless smokiness smoking smoky smolder smooth smother smudge smudgy
smuggler smuggling smugly smugness snack snagged snaking snap snare snarl
snazzy sneak sneer sneeze sneezing snide sniff snippet snipping snitch
snooper snooze snore snoring snorkel snort snout snowbird snowboard
snowbound snowcap snowdrift snowdrop snowfall snowfield snowflake snowiness
snowless snowman snowplow snowshoe snowstorm snowsuit snowy snub snuff
snuggle snugly snugness speak spearfish spearhead spearman spearmint species
specimen specked speckled specks spectacle spectator spectrum speculate
speech speed spellbind speller spelling spendable spender spending spent
spew sphere spherical sphinx spider spied spiffy spill spilt spinach spinal
spindle spinner spinning spinout spinster spiny spiral spirited spiritism
spirits spiritual splashed splashing splashy splatter spleen splendid
splendor splice splicing splinter splotchy splurge spoilage spoiled spoiler
spoiling spoils spoken spokesman sponge spongy sponsor spoof spookily spooky
spool spoon spore sporting sports sporty spotless spotlight spotted spotter
spotting spotty spousal spouse spout sprain sprang sprawl spray spree sprig
spring sprinkled sprinkler sprint sprite sprout spruce sprung spry spud spur
sputter spyglass squabble squad squall squander squash squatted squatter
squatting squeak squealer squealing squeamish squeegee squeeze squeezing
squid squiggle squiggly squint squire squirt squishier squishy stability
stabilize stable stack stadium staff stage staging stagnant stagnate
stainable stained staining stainless stalemate staleness stalling stallion
stamina stammer stamp stand stank staple stapling starboard starch stardom
stardust starfish stargazer staring stark starless starlet starlight starlit
starring starry starship starter starting startle startling startup starved
starving stash state static statistic statue stature status statute
statutory staunch stays steadfast steadier steadily steadying steam steed
steep steerable steering steersman stegosaur stellar stem stench stencil
step stereo sterile sterility sterilize sterling sternness sternum stew
stick stiffen stiffly stiffness stifle stifling stillness stilt stimulant
stimulate stimuli stimulus stinger stingily stinging stingray stingy
stinking stinky stipend stipulate stir stitch stock stoic stoke stole stomp
stonewall stoneware stonework stoning stony stood stooge stool stoop
stoplight stoppable stoppage stopped stopper stopping stopwatch storable
storage storeroom storewide storm stout stove stowaway stowing straddle
straggler strained strainer straining strangely stranger strangle strategic
strategy stratus straw stray streak stream street strength strenuous strep
stress stretch strewn stricken strict stride strife strike striking strive
striving strobe strode stroller strongbox strongly strongman struck
structure strudel struggle strum strung strut stubbed stubble stubbly
stubborn stucco stuck student studied studio study stuffed stuffing stuffy
stumble stumbling stump stung stunned stunner stunning stunt stupor sturdily
sturdy styling stylishly stylist stylized stylus suave subarctic subatomic
subdivide subdued subduing subfloor subgroup subheader subject sublease
sublet sublevel sublime submarine submerge submersed submitter subpanel
subpar subplot subprime subscribe subscript subsector subside subsiding
subsidize subsidy subsoil subsonic substance subsystem subtext subtitle
subtly subtotal subtract subtype suburb subway subwoofer subzero succulent
such suction sudden sudoku suds sufferer suffering suffice suffix suffocate
suffrage sugar suggest suing suitable suitably suitcase suitor sulfate
sulfide sulfite sulfur sulk sullen sulphate sulphuric sultry superbowl
superglue superhero superior superjet superman supermom supernova supervise
supper supplier supply support supremacy supreme surcharge surely sureness
surface surfacing surfboard surfer surgery surgical surging surname surpass
surplus surprise surreal surrender surrogate surround survey survival
survive surviving survivor sushi suspect suspend suspense sustained
sustainer swab swaddling swagger swampland swan swapping swarm sway swear
sweat sweep swell swept swerve swifter swiftly swiftness swimmable swimmer
swimming swimsuit swimwear swinger swinging swipe swirl switch swivel
swizzle swooned swoop swoosh swore sworn swung sycamore sympathy symphonic
symphony symptom synapse syndrome synergy synopses synopsis synthesis
synthetic syrup system tabasco tabby tableful tables tablet tableware
tabloid tackiness tacking tackle tackling tacky taco tactful tactical
tactics tactile tactless tadpole taekwondo tag tainted take taking talcum
talisman tall talon tamale tameness tamer tamper tank tanned tannery tanning
tantrum tapeless tapered tapering tapestry tapioca tapping taps tarantula
target tarmac tarnish tarot tartar tartly tartness task tassel taste
tastiness tasting tasty tattered tattle tattling tattoo taunt tavern thank
that thaw theater theatrics thee theft theme theology theorize thermal
thermos thesaurus these thesis thespian thicken thicket thickness thieving
thievish thigh thimble thing think thinly thinner thinness thinning
thirstily thirsting thirsty thirteen thirty thong thorn those thousand
thrash thread threaten threefold thrift thrill thrive thriving throat
throbbing throng throttle throwaway throwback thrower throwing thud thumb
thumping thursday thus thwarting thyself tiara tibia tidal tidbit tidiness
tidings tidy tiger tighten tightly tightness tightrope tightwad tigress tile
tiling till tilt timid timing timothy tinderbox tinfoil tingle tingling
tingly tinker tinkling tinsel tinsmith tint tinwork tiny tipoff tipped
tipper tipping tiptoeing tiptop tiring tissue trace tracing track traction
tractor trade trading tradition traffic tragedy trailing trailside train
traitor trance tranquil transfer transform translate transpire transport
transpose trapdoor trapeze trapezoid trapped trapper trapping traps trash
travel traverse travesty tray treachery treading treadmill treason treat
treble tree trekker tremble trembling tremor trench trend trespass triage
trial triangle tribesman tribunal tribune tributary tribute triceps trickery
trickily tricking trickle trickster tricky tricolor tricycle trident tried
trifle trifocals trillion trilogy trimester trimmer trimming trimness
trinity trio tripod tripping triumph trivial trodden trolling trombone
trophy tropical tropics trouble troubling trough trousers trout trowel truce
truck truffle trump trunks trustable trustee trustful trusting trustless
truth try tubby tubeless tubular tucking tuesday tug tuition tulip tumble
tumbling tummy turban turbine turbofan turbojet turbulent turf turkey
turmoil turret turtle tusk tutor tutu tux tweak tweed tweet tweezers twelve
twentieth twenty twerp twice twiddle twiddling twig twilight twine twins
twirl twistable twisted twister twisting twisty twitch twitter tycoon tying
tyke udder ultimate ultimatum ultra umbilical umbrella umpire unabashed
unable unadorned unadvised unafraid unaired unaligned unaltered unarmored
unashamed unaudited unawake unaware unbaked unbalance unbeaten unbend unbent
unbiased unbitten unblended unblessed unblock unbolted unbounded unboxed
unbraided unbridle unbroken unbuckled unbundle unburned unbutton uncanny
uncapped uncaring uncertain unchain unchanged uncharted uncheck uncivil
unclad unclaimed unclamped unclasp uncle unclip uncloak unclog unclothed
uncoated uncoiled uncolored uncombed uncommon uncooked uncork uncorrupt
uncounted uncouple uncouth uncover uncross uncrown uncrushed uncured
uncurious uncurled uncut undamaged undated undaunted undead undecided
undefined underage underarm undercoat undercook undercut underdog underdone
underfed underfeed underfoot undergo undergrad underhand underline underling
undermine undermost underpaid underpass underpay underrate undertake
undertone undertook undertow underuse underwear underwent underwire
undesired undiluted undivided undocked undoing undone undrafted undress
undrilled undusted undying unearned unearth unease uneasily uneasy uneatable
uneaten unedited unelected unending unengaged unenvied unequal unethical
uneven unexpired unexposed unfailing unfair unfasten unfazed unfeeling
unfiled unfilled unfitted unfitting unfixable unfixed unflawed unfocused
unfold unfounded unframed unfreeze unfrosted unfrozen unfunded unglazed
ungloved unglue ungodly ungraded ungreased unguarded unguided unhappily
unhappy unharmed unhealthy unheard unhearing unheated unhelpful unhidden
unhinge unhitched unholy unhook unicorn unicycle unified unifier uniformed
uniformly unify unimpeded uninjured uninstall uninsured uninvited union
uniquely unisexual unison unissued unit universal universe unjustly unkempt
unkind unknotted unknowing unknown unlaced unlatch unlawful unleaded
unlearned unleash unless unleveled unlighted unlikable unlimited unlined
unlinked unlisted unlit unlivable unloaded unloader unlocked unlocking
unlovable unloved unlovely unloving unluckily unlucky unmade unmanaged
unmanned unmapped unmarked unmasked unmasking unmatched unmindful unmixable
unmixed unmolded unmoral unmovable unmoved unmoving unnamable unnamed
unnatural unneeded unnerve unnerving unnoticed unopened unopposed unpack
unpadded unpaid unpainted unpaired unpaved unpeeled unpicked unpiloted
unpinned unplanned unplanted unpleased unpledged unplowed unplug unpopular
unproven unquote unranked unrated unraveled unreached unread unreal
unreeling unrefined unrelated unrented unrest unretired unrevised unrigged
unripe unrivaled unroasted unrobed unroll unruffled unruly unrushed unsaddle
unsafe unsaid unsalted unsaved unsavory unscathed unscented unscrew unsealed
unseated unsecured unseeing unseemly unseen unselect unselfish unsent
unsettled unshackle unshaken unshaved unshaven unsheathe unshipped unsightly
unsigned unskilled unsliced unsmooth unsnap unsocial unsoiled unsold
unsolved unsorted unspoiled unspoken unstable unstaffed unstamped unsteady
unsterile unstirred unstitch unstopped unstuck unstuffed unstylish unsubtle
unsubtly unsuited unsure unsworn untagged untainted untaken untamed
untangled untapped untaxed unthawed unthread untidy untie until untimed
untimely untitled untoasted untold untouched untracked untrained untreated
untried untrimmed untrue untruth unturned untwist untying unusable unused
unusual unvalued unvaried unvarying unveiled unveiling unvented unviable
unvisited unvocal unwanted unwarlike unwary unwashed unwatched unweave unwed
unwelcome unwell unwieldy unwilling unwind unwired unwitting unwomanly
unworldly unworn unworried unworthy unwound unwoven unwrapped unwritten
unzip upbeat upchuck upcoming upcountry update upfront upgrade upheaval
upheld uphill uphold uplifted uplifting upload upon upper upright uprising
upriver uproar uproot upscale upside upstage upstairs upstart upstate
upstream upstroke upswing uptake uptight uptown upturned upward upwind
uranium urban urchin urethane urgency urgent urging urologist urology usable
usage useable used uselessly user usher usual utensil utility utilize utmost
utopia utter vacancy vacant vacate vacation vagabond vagrancy vagrantly
vaguely vagueness valiant valid valium valley valuables value vanilla vanish
vanity vanquish vantage vaporizer variable variably varied variety various
varmint varnish varsity varying vascular vaseline vastly vastness veal vegan
veggie vehicular velcro velocity velvet vendetta vending vendor veneering
vengeful venomous ventricle venture venue venus verbalize verbally verbose
verdict verify verse version versus vertebrae vertical vertigo very vessel
vest veteran veto vexingly viability viable vibes vice vicinity victory
video viewable viewer viewing viewless viewpoint vigorous village villain
vindicate vineyard vintage violate violation violator violet violin viper
viral virtual virtuous virus visa viscosity viscous viselike visible visibly
vision visiting visitor visor vista vitality vitalize vitally vitamins
vivacious vividly vividness vixen vocalist vocalize vocally vocation voice
voicing void volatile volley voltage volumes voter voting voucher vowed
vowel voyage wackiness wad wafer waffle waged wager wages waggle wagon wake
waking walk walmart walnut walrus waltz wand wannabe wanted wanting wasabi
washable washbasin washboard washbowl washcloth washday washed washer
washhouse washing washout washroom washstand washtub wasp wasting watch
water waviness waving wavy whacking whacky wham wharf wheat whenever whiff
whimsical whinny whiny whisking whoever whole whomever whoopee whooping
whoops why wick widely widen widget widow width wieldable wielder wife wifi
wikipedia wildcard wildcat wilder wildfire wildfowl wildland wildlife wildly
wildness willed willfully willing willow willpower wilt wimp wince wincing
wind wing winking winner winnings winter wipe wired wireless wiring wiry
wisdom wise wish wisplike wispy wistful wizard wobble wobbling wobbly wok
wolf wolverine womanhood womankind womanless womanlike womanly womb woof
wooing wool woozy word work worried worrier worrisome worry worsening
worshiper worst wound woven wow wrangle wrath wreath wreckage wrecker
wrecking wrench wriggle wriggly wrinkle wrinkly wrist writing written
wrongdoer wronged wrongful wrongly wrongness wrought xbox xerox yahoo yam
yanking yapping yard yarn yeah yearbook yearling yearly yearning yeast
yelling yelp yen yesterday yiddish yield yin yippee yodel yoga yogurt yonder
yoyo yummy zap zealous zebra zen zeppelin zero zestfully zesty zigzagged
zipfile zipping zippy zips zit zodiac zombie zone zoning zookeeper zoologist
zoology zoom
"""
WORDLIST: Tuple[str, ...] = tuple(_WORDLIST_TEXT.split())
WORDLIST_SHA256 = "76e3348ad957cad7d9c5c68873e89410ed998c19f4956367ab52d9aec4eee884"
if (len(WORDLIST) != 7772 or
        hashlib.sha256("\n".join(WORDLIST).encode("ascii")).hexdigest() != WORDLIST_SHA256):
    raise ImportError("FSS3 word list is corrupted")
_WORDSET = frozenset(WORDLIST)
GENERATED_PASSPHRASE_BITS = round(PASSPHRASE_WORDS * math.log2(len(WORDLIST)), 1)


# ---------------------------------------------------------------------------
# Password tools
# ---------------------------------------------------------------------------
def _nfc(password: str) -> str:
    if not isinstance(password, str):
        raise PasswordPolicyError("The password must be text.")
    return unicodedata.normalize("NFC", password)


def check_password_policy(password: str) -> None:
    """Raise PasswordPolicyError unless the password has 12-128 characters.
    This length rule is the only hard block on passwords."""
    length = len(_nfc(password))
    if length < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at least {PASSWORD_MIN_LENGTH} characters.")
    if length > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at most {PASSWORD_MAX_LENGTH} characters.")


def _normalize_passphrase(password: str) -> str:
    """Generated passphrases ignore case, surrounding spaces, and accept
    spaces (or repeated separators) in place of the separator."""
    words = [w for w in re.split(r"[\s\-]+", _nfc(password).strip().lower()) if w]
    return PASSPHRASE_SEPARATOR.join(words)


def _password_bytes(password: str, kind: int) -> bytes:
    if kind == PASSWORD_PASSPHRASE:
        return _normalize_passphrase(password).encode("utf-8")
    return _nfc(password).encode("utf-8")


def generate_characters() -> str:
    """12 random characters from the 94 printable ASCII symbols (~78.7 bits)."""
    return "".join(secrets.choice(_PRINTABLE_ASCII)
                   for _ in range(GENERATED_CHARACTERS_LENGTH))


def generate_passphrase() -> str:
    """6 random words from the embedded word list (~77.5 bits)."""
    return PASSPHRASE_SEPARATOR.join(secrets.choice(WORDLIST)
                                     for _ in range(PASSPHRASE_WORDS))


def _is_generated_passphrase(password: str) -> bool:
    words = _normalize_passphrase(password).split(PASSPHRASE_SEPARATOR)
    return len(words) == PASSPHRASE_WORDS and all(w in _WORDSET for w in words)


# --- strength evaluation ----------------------------------------------------
# Short lists of very common passwords and words. They are deliberately
# small: the evaluator advises, it never blocks.
_COMMON_PASSWORDS = frozenset("""
password passw0rd password1 123456 1234567 12345678 123456789 1234567890
qwerty qwertyuiop asdfgh asdfghjkl zxcvbnm abc123 111111 000000 123123 654321
iloveyou letmein welcome admin administrator monkey dragon master shadow
sunshine princess football baseball superman batman trustno1 starwars login
freedom whatever hello qazwsx michael jordan secret changeme default
ciao ciaociao amore tiamo password123 juventus forzajuve forzanapoli forzainter
forzamilan forzaroma napoli milan inter roma lazio torino fiorentina
""".split())

_COMMON_WORDS = frozenset("""
amore ciao casa sole mare luna cielo stella fiore gatto gatta cane topo cavallo
leone tigre orso lupo volpe aquila pane vino acqua fuoco terra aria vento
neve pioggia notte giorno sera mattina estate inverno autunno primavera
rosso verde blu nero bianco giallo rosa viola oro argento ferro
mamma papa padre madre figlio figlia fratello sorella nonno nonna zio zia
amico amica bello bella dolce felice libero libera vita morte cuore anima
italia italiano italiana roma milano napoli torino firenze venezia bologna
genova palermo bari verona padova trieste catania sicilia sardegna
calcio juve juventus inter milan lazio napoli forza campione
segreto chiave porta finestra scuola lavoro ufficio computer telefono
marco luca andrea matteo francesco giuseppe giovanni antonio mario luigi
paolo alessandro lorenzo davide simone stefano roberto federico riccardo
maria anna giulia francesca sara laura chiara martina sofia elena valentina
alessandra silvia paola federica giorgia alice aurora emma
password admin user utente prova test welcome hello love lover
dragon monkey master shadow sunshine princess summer winter spring autumn
""".split())

_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                  "qwertzuiop", "azertyuiop", "yxcvbnm")


@dataclass(frozen=True)
class PasswordEvaluation:
    level: str                 # "weak", "medium" or "strong"
    bits: float                # conservative estimate of guessing work
    notes: Tuple[str, ...] = field(default_factory=tuple)


_VOWELS = frozenset("aeiouy\u00e0\u00e8\u00e9\u00ec\u00f2\u00f9")


def _class_size(ch: str) -> int:
    if ch.isascii():
        if ch.isdigit():
            return 10
        if ch.isalpha():
            return 26
        return 33
    return 100


def _classes(password: str) -> int:
    kinds = set()
    for ch in password:
        if not ch.isascii():
            kinds.add("other")
        elif ch.isdigit():
            kinds.add("digit")
        elif ch.isalpha():
            kinds.add("upper" if ch.isupper() else "lower")
        else:
            kinds.add("symbol")
    return max(len(kinds), 1)


def _pronounceable(run: str) -> bool:
    """Looks like a word of some language (vowels, no long consonant runs)."""
    vowels = sum(1 for c in run if c in _VOWELS)
    if vowels * 100 < len(run) * 35:
        return False
    consonants = vowel_run = 0
    for c in run:
        if c in _VOWELS:
            consonants, vowel_run = 0, vowel_run + 1
        else:
            consonants, vowel_run = consonants + 1, 0
        if consonants > 3 or vowel_run > 3:
            return False
    return True


def _word_case(chunk: str) -> bool:
    """Words are typed lower case, upper case or Capitalised; random
    mixed case (e.g. 'qMdK') is not treated as a word."""
    return chunk == chunk.lower() or chunk == chunk.upper() or chunk == chunk.capitalize()


def _match_at(pw: str, lower: str, i: int) -> Tuple[int, float, str]:
    """Longest recognised pattern starting at position i:
    (length, cost in bits, kind). Length 0 means no pattern."""
    best = (0, 0.0, "")
    n = len(lower)
    # dictionary words (3+ letters)
    for j in range(min(n, i + 20), i + 2, -1):
        piece = lower[i:j]
        if not _word_case(pw[i:j]):
            continue
        if piece in _COMMON_PASSWORDS:
            best = max(best, (j - i, 8.0, "common"), key=lambda m: m[0])
            break
        if piece in _COMMON_WORDS:
            best = max(best, (j - i, 9.0, "word"), key=lambda m: m[0])
            break
        if piece in _WORDSET:
            best = max(best, (j - i, math.log2(len(WORDLIST)), "word"), key=lambda m: m[0])
            break
    # unknown but word-like letter run (any language): about 4 million words
    # (a letter run ends at a non-letter or at a camelCase boundary)
    j = i + 1 if pw[i].isalpha() else i
    while j < n and pw[j].isalpha() and not (pw[j].isupper() and pw[j - 1].islower()):
        j += 1
    starts_word = i == 0 or not pw[i - 1].isalpha() or (pw[i].isupper() and pw[i - 1].islower())
    if starts_word and j - i > best[0] and _word_case(pw[i:j]) and _pronounceable(lower[i:j]):
        if j - i >= 4:
            best = (j - i, 16.0, "word")   # about 65,000 common words
        elif j - i >= 2 and (i == 0 or pw[i - 1].isspace()) and (j == n or pw[j].isspace()):
            best = (j - i, 10.0, "word")   # short word between spaces: 'la', 'mia', 'of'

    # years 1900-2099
    piece = lower[i:i + 4]
    if len(piece) == 4 and piece.isdigit() and 1900 <= int(piece) <= 2099:
        if best[0] < 4:
            best = (4, math.log2(200), "year")
    # repeated character
    j = i
    while j < n and lower[j] == lower[i]:
        j += 1
    if j - i >= 3 and j - i > best[0]:
        best = (j - i, math.log2(95) + math.log2(j - i), "repeat")
    # ascending / descending runs (abcd, 4321)
    for step in (1, -1):
        j = i + 1
        while j < n and ord(lower[j]) - ord(lower[j - 1]) == step:
            j += 1
        if j - i >= 3 and j - i > best[0]:
            best = (j - i, math.log2(95) + math.log2(j - i) + 1, "sequence")
    # keyboard rows
    for row in _KEYBOARD_ROWS:
        for text in (row, row[::-1]):
            j = i
            while j < n and j - i < len(text) and lower[i:j + 1] in text:
                j += 1
            if j - i >= 4 and j - i > best[0]:
                best = (j - i, math.log2(len(_KEYBOARD_ROWS) * 20) + math.log2(j - i), "keyboard")
    return best


def evaluate_password(password: str) -> PasswordEvaluation:
    """Conservative strength estimate of a password typed by the user.
    Advisory only: it never blocks. Levels: weak < 50 bits, medium 50-69,
    strong >= 70. Generated passwords do not need it: their strength is
    known by construction (GENERATED_CHARACTERS_BITS, GENERATED_PASSPHRASE_BITS)."""
    pw = _nfc(password)
    notes: List[str] = []
    if not pw:
        return PasswordEvaluation("weak", 0.0, ("Empty password.",))
    if len(pw) < PASSWORD_MIN_LENGTH:
        notes.append(f"Shorter than {PASSWORD_MIN_LENGTH} characters: it will be refused.")
    lower = pw.lower()
    if lower in _COMMON_PASSWORDS or _normalize_passphrase(pw) in _COMMON_PASSWORDS:
        return PasswordEvaluation("weak", 8.0, tuple(notes + ["Very common password."]))
    mix_bits = math.log2(_classes(pw))
    bits = 0.0
    seen_kinds = set()
    separators_used = set()
    i = 0
    while i < len(pw):
        length, cost, kind = _match_at(pw, lower, i)
        if length:
            chunk = pw[i:i + length]
            if kind == "word" and chunk != chunk.lower():
                cost += 1.0  # capitalisation
            bits += cost
            seen_kinds.add(kind)
            i += length
            continue
        ch = pw[i]
        if not ch.isalnum() and ch in separators_used:
            bits += 1.0  # the same separator again, e.g. between words
        else:
            bits += math.log2(_class_size(ch)) + mix_bits
            if not ch.isalnum():
                separators_used.add(ch)
        i += 1
    if "common" in seen_kinds or "word" in seen_kinds:
        notes.append("Contains common words or names.")
    if "year" in seen_kinds:
        notes.append("Contains a year.")
    if seen_kinds & {"repeat", "sequence", "keyboard"}:
        notes.append("Contains repetitions, sequences or keyboard patterns.")
    bits = round(bits, 1)
    if len(pw) < PASSWORD_MIN_LENGTH or bits < WEAK_BELOW_BITS:
        level = "weak"
    elif bits < STRONG_FROM_BITS:
        level = "medium"
    else:
        level = "strong"
    return PasswordEvaluation(level, bits, tuple(notes))


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------
class PublicKey:
    """FSS3 public key: ML-KEM-1024 encapsulation key + X25519 public key."""

    __slots__ = ("_mlkem", "_x25519", "_mlkem_bytes", "_x25519_bytes")

    def __init__(self, mlkem_bytes: bytes, x25519_bytes: bytes):
        try:
            self._mlkem = mlkem.MLKEM1024PublicKey.from_public_bytes(mlkem_bytes)
            self._x25519 = x25519.X25519PublicKey.from_public_bytes(x25519_bytes)
        except Exception:
            raise UnsupportedFormatError("Invalid FSS3 public key.") from None
        self._mlkem_bytes = bytes(mlkem_bytes)
        self._x25519_bytes = bytes(x25519_bytes)

    def to_bytes(self) -> bytes:
        """Canonical form: version | ML-KEM-1024 key (1568) | X25519 key (32)."""
        return bytes([KEY_BLOB_VERSION]) + self._mlkem_bytes + self._x25519_bytes

    def to_text(self) -> str:
        body = base64.b64encode(self.to_bytes()).decode("ascii")
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return "\n".join([PUBLIC_KEY_PEM_BEGIN, *lines, PUBLIC_KEY_PEM_END]) + "\n"

    def fingerprint(self) -> str:
        """SHA-256 of the canonical form, 64 hex digits."""
        return hashlib.sha256(self.to_bytes()).hexdigest()

    def fingerprint_display(self) -> str:
        """Fingerprint in upper-case groups of four, for reading aloud."""
        fp = self.fingerprint().upper()
        return " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))

    def __eq__(self, other):
        return isinstance(other, PublicKey) and hmac.compare_digest(self.to_bytes(), other.to_bytes())

    def __hash__(self):
        return hash(self.to_bytes())

    def __repr__(self):
        return f"<FSS3 PublicKey {self.fingerprint()[:16]}>"


class PrivateKey:
    """FSS3 private key, held in memory only after load_private_key().

    Only the library key objects are kept: the raw private bytes are not
    stored in this object (Python cannot reliably wipe memory, so the less
    is kept, the better). Callers should drop the object after use."""

    __slots__ = ("_mlkem", "_x25519", "_public")

    def __init__(self, blob: bytes):
        if len(blob) != PRIVATE_KEY_SIZE or blob[0] != KEY_BLOB_VERSION:
            raise DamagedDataError("The private-key file content is not valid.")
        try:
            self._mlkem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(blob[1:1 + MLKEM_SEED_SIZE])
            self._x25519 = x25519.X25519PrivateKey.from_private_bytes(blob[1 + MLKEM_SEED_SIZE:])
        except Exception:
            raise DamagedDataError("The private-key file content is not valid.") from None
        self._public = PublicKey(self._mlkem.public_key().public_bytes_raw(),
                                 self._x25519.public_key().public_bytes_raw())

    @property
    def public_key(self) -> PublicKey:
        return self._public

    def __repr__(self):
        return f"<FSS3 PrivateKey for {self._public.fingerprint()[:16]}>"


def public_key_from_bytes(data: bytes) -> PublicKey:
    if len(data) != PUBLIC_KEY_SIZE or data[0] != KEY_BLOB_VERSION:
        raise UnsupportedFormatError("Invalid FSS3 public key.")
    return PublicKey(data[1:1 + MLKEM_PUBLIC_SIZE], data[1 + MLKEM_PUBLIC_SIZE:])


def public_key_from_text(text: str) -> PublicKey:
    if not isinstance(text, str) or len(text) > 8192:
        raise UnsupportedFormatError("Invalid FSS3 public key.")
    match = re.search(re.escape(PUBLIC_KEY_PEM_BEGIN) + r"(.*?)" + re.escape(PUBLIC_KEY_PEM_END),
                      text, re.S)
    if not match:
        raise UnsupportedFormatError("This is not an FSS3 public key.")
    try:
        data = base64.b64decode("".join(match.group(1).split()), validate=True)
    except Exception:
        raise UnsupportedFormatError("Invalid FSS3 public key.") from None
    return public_key_from_bytes(data)


def generate_keypair(password: str, password_kind: int = PASSWORD_FREE) -> Tuple[PublicKey, bytes]:
    """New FSS3 key pair. Returns the public key and the private-key file:
    an FSS3 password-mode container (content type 'private key'). A private
    key always has a password."""
    mlkem_seed = secrets.token_bytes(MLKEM_SEED_SIZE)
    x_secret = x25519.X25519PrivateKey.generate().private_bytes_raw()
    blob = bytes([KEY_BLOB_VERSION]) + mlkem_seed + x_secret
    private = PrivateKey(blob)
    container = encrypt_with_password(blob, CONTENT_PRIVATE_KEY, password, password_kind)
    return private.public_key, container


def _open_private_key_blob(container: bytes, password: str) -> bytes:
    info = inspect(container)
    if info.mode != MODE_PASSWORD or info.content_type != CONTENT_PRIVATE_KEY:
        raise UnsupportedFormatError("This file is not an FSS3 private key.")
    try:
        _, blob = decrypt(container, password=password)
    except WrongSecretError:
        raise PrivateKeyPasswordError("Wrong password for this private key.") from None
    return blob


def load_private_key(container: bytes, password: str) -> PrivateKey:
    """Open a private-key file. Raises PrivateKeyPasswordError for a wrong
    password and UnsupportedFormatError if the file is not a private key."""
    return PrivateKey(_open_private_key_blob(container, password))


def change_private_key_password(container: bytes, old_password: str, new_password: str,
                                new_password_kind: int = PASSWORD_FREE) -> bytes:
    """Re-encrypt a private-key file under a new password. The file is read
    again here: loaded PrivateKey objects never hold the raw key bytes."""
    check_password_policy(new_password)
    blob = _open_private_key_blob(container, old_password)
    return encrypt_with_password(blob, CONTENT_PRIVATE_KEY, new_password, new_password_kind)


# ---------------------------------------------------------------------------
# Content helpers
# ---------------------------------------------------------------------------
def pack_file(name: str, data: bytes) -> bytes:
    """Plaintext of a file container: name (UTF-8) | 0x00 | bytes."""
    if not isinstance(name, str):
        raise FSS3Error("The file name must be text.")
    raw = name.replace("\\", "/").rsplit("/", 1)[-1].encode("utf-8")
    if not 0 < len(raw) <= MAX_FILE_NAME_BYTES or b"\x00" in raw:
        raise FSS3Error("Invalid file name.")
    if len(data) > MAX_FILE_SIZE:
        raise FSS3Error("The file exceeds the 1 GiB limit.")
    return raw + b"\x00" + bytes(data)


_RESERVED_NAMES = frozenset({"CON", "PRN", "AUX", "NUL"}
                           | {f"{p}{n}" for p in ("COM", "LPT") for n in range(1, 10)})


def safe_file_name(name: str) -> str:
    """A file name that is safe to create on Windows, macOS, Linux and
    Android: no folders ('../', '\\', drive letters), no control or
    Windows-forbidden characters, no trailing dots or spaces, no reserved
    device names (CON, NUL, COM1...). Ordinary Unicode names are kept."""
    if not isinstance(name, str):
        name = ""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch if ch.isprintable() and ch not in '<>:"/\\|?*' else "_" for ch in name)
    name = name.strip().rstrip(". ")
    if not name or set(name) <= {"."}:
        name = "file"
    if name.split(".")[0].strip().upper() in _RESERVED_NAMES:
        name = "_" + name
    if len(name.encode("utf-8")) > MAX_FILE_NAME_BYTES:
        stem, dot, ext = name.rpartition(".")
        if not dot or not stem or len(ext) > 16:
            stem, ext = name, ""
        ext = "." + ext if ext else ""
        while stem and len((stem + ext).encode("utf-8")) > MAX_FILE_NAME_BYTES:
            stem = stem[:-1]
        name = stem.rstrip(". ") + ext
    return name


def _split_file(plaintext) -> Tuple[str, int]:
    pos = bytes(plaintext[:MAX_FILE_NAME_BYTES + 1]).find(b"\x00")
    if pos <= 0:
        raise DamagedDataError("The file name inside the container is not valid.")
    try:
        name = bytes(plaintext[:pos]).decode("utf-8")
    except UnicodeDecodeError:
        raise DamagedDataError("The file name inside the container is not valid.") from None
    return name, pos + 1


def unpack_file(plaintext: bytes) -> Tuple[str, memoryview]:
    """Inverse of pack_file. Returns (name, content).

    The name is already made safe with safe_file_name(): it never contains
    a folder or a forbidden character. The caller still chooses the folder
    and must not overwrite existing files without asking.

    The content is a read-only memoryview on the decrypted bytes (no copy,
    so a large file is not held twice in memory). It can be written to a
    file directly; use bytes(content) only if a copy is really needed."""
    name, start = _split_file(plaintext)
    return safe_file_name(name), memoryview(plaintext).toreadonly()[start:]


_U32 = struct.Struct(">I")


def _stored_name(name) -> bytes:
    if not isinstance(name, str):
        raise FSS3Error("The file name must be text.")
    raw = name.replace("\\", "/").rsplit("/", 1)[-1].encode("utf-8")
    if not 0 < len(raw) <= MAX_FILE_NAME_BYTES or b"\x00" in raw:
        raise FSS3Error("Invalid file name.")
    return raw


def pack_message(text: str, attachments) -> bytes:
    """Plaintext of a message: a text (may be empty, up to 1 MiB) with 1 to 5
    attached files (name, bytes), together up to 1 GiB.

    Layout: text length (4) | text (UTF-8) | number of files (1) | for each
    file: name length (1) | name (UTF-8, no folders) | size (4) | bytes.
    A message without attachments is simply a text (CONTENT_TEXT)."""
    if not isinstance(text, str):
        raise FSS3Error("The message text must be text.")
    attachments = list(attachments)
    if not 1 <= len(attachments) <= MAX_MESSAGE_ATTACHMENTS:
        raise FSS3Error(f"A message has 1 to {MAX_MESSAGE_ATTACHMENTS} attached files.")
    text_bytes = text.encode("utf-8")
    if len(text_bytes) > MAX_TEXT_SIZE:
        raise FSS3Error("The message text exceeds the 1 MiB limit.")
    if sum(len(data) for _, data in attachments) > MAX_FILE_SIZE:
        raise FSS3Error("The attached files exceed the 1 GiB limit.")
    parts = [_U32.pack(len(text_bytes)), text_bytes, bytes([len(attachments)])]
    for name, data in attachments:
        raw = _stored_name(name)
        parts += [bytes([len(raw)]), raw, _U32.pack(len(data)), data]
    return b"".join(parts)


def _split_message(plaintext):
    """(text, [(stored name, start, end)]), checking every length exactly."""
    view = memoryview(plaintext)
    bad = "The message inside the container is not valid."
    if len(view) < 5:
        raise DamagedDataError(bad)
    text_len = _U32.unpack_from(view, 0)[0]
    pos = 4
    if text_len > MAX_TEXT_SIZE or pos + text_len + 1 > len(view):
        raise DamagedDataError(bad)
    try:
        text = bytes(view[pos:pos + text_len]).decode("utf-8")
    except UnicodeDecodeError:
        raise DamagedDataError(bad) from None
    pos += text_len
    count = view[pos]
    pos += 1
    if not 1 <= count <= MAX_MESSAGE_ATTACHMENTS:
        raise DamagedDataError(bad)
    files, total = [], 0
    for _ in range(count):
        if pos + 1 > len(view):
            raise DamagedDataError(bad)
        name_len = view[pos]
        pos += 1
        if name_len == 0 or pos + name_len + 4 > len(view):
            raise DamagedDataError(bad)
        raw = bytes(view[pos:pos + name_len])
        pos += name_len
        if b"\x00" in raw:
            raise DamagedDataError(bad)
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise DamagedDataError(bad) from None
        size = _U32.unpack_from(view, pos)[0]
        pos += 4
        total += size
        if total > MAX_FILE_SIZE or pos + size > len(view):
            raise DamagedDataError(bad)
        files.append((name, pos, pos + size))
        pos += size
    if pos != len(view):
        raise DamagedDataError(bad)
    return text, files


def unpack_message(plaintext: bytes) -> Tuple[str, List[Tuple[str, memoryview]]]:
    """Inverse of pack_message. Returns (text, [(name, content), ...]).

    Every name is made safe with safe_file_name() and is unique inside the
    message (a repeated name becomes 'name (2).ext'). Contents are
    read-only views on the decrypted bytes, as in unpack_file()."""
    text, files = _split_message(plaintext)
    view = memoryview(plaintext).toreadonly()
    used, out = set(), []
    for stored, start, end in files:
        name = safe_file_name(stored)
        stem, dot, ext = name.rpartition(".")
        if not dot or not stem:
            stem, ext = name, ""
        ext = "." + ext if ext else ""
        unique, n = name, 2
        while unique.lower() in used:
            unique = f"{stem} ({n}){ext}"
            n += 1
        used.add(unique.lower())
        out.append((unique, view[start:end]))
    return text, out


def _check_plaintext(content_type: int, plaintext: bytes) -> None:
    if len(plaintext) > _MAX_PLAINTEXT[content_type]:
        raise FSS3Error("The content exceeds the size limit for its type.")
    if content_type == CONTENT_TEXT:
        try:
            plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise FSS3Error("Text content must be UTF-8.") from None
    elif content_type == CONTENT_FILE:
        _split_file(plaintext)
    elif content_type == CONTENT_MESSAGE:
        _split_message(plaintext)
    elif content_type == CONTENT_PRIVATE_KEY:
        PrivateKey(plaintext)
    elif content_type == CONTENT_PUBLIC_KEY:
        public_key_from_bytes(plaintext)


# ---------------------------------------------------------------------------
# Container
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ContainerInfo:
    """Public facts readable without any secret (all of them are in clear)."""
    mode: int
    content_type: int
    password_kind: Optional[int]
    size: int


@dataclass(frozen=True)
class _Parsed:
    mode: int
    suite: int
    content_type: int
    password_kind: Optional[int]
    argon2: Optional[Tuple[int, int, int]]
    salt: bytes
    mlkem_ct: Optional[bytes]
    x25519_ct: Optional[bytes]
    check: bytes
    nonce: bytes
    header: bytes
    body: memoryview


def _fixed_prefix(mode: int, content_type: int) -> bytes:
    return _COMMON.pack(MAGIC, FORMAT_VERSION, mode, _SUITE_FOR_MODE[mode], content_type)


def _parse(data: bytes) -> _Parsed:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise UnsupportedFormatError("The container must be bytes.")
    # A read-only view: header fields are copied (they are small), the
    # encrypted body is not, so a large container is not held twice.
    data = memoryview(data).cast("B").toreadonly()
    if len(data) < _COMMON.size or data[:len(MAGIC)] != MAGIC:
        raise UnsupportedFormatError("This is not an FSS3 container.")
    if len(data) > MAX_CONTAINER_SIZE:
        raise UnsupportedFormatError("The container exceeds the size limit.")
    magic, version, mode, suite, content_type = _COMMON.unpack_from(data)
    if version != FORMAT_VERSION:
        raise UnsupportedFormatError("Unsupported FSS3 version: update the application.")
    if mode not in _SUITE_FOR_MODE or suite != _SUITE_FOR_MODE[mode]:
        raise UnsupportedFormatError("Unsupported FSS3 mode or algorithm suite.")
    if content_type not in _CONTENT_TYPES:
        raise UnsupportedFormatError("Unsupported FSS3 content type.")
    if mode == MODE_KEYS and content_type == CONTENT_PRIVATE_KEY:
        raise UnsupportedFormatError("A private key must be in password mode.")
    pos = _COMMON.size
    kind = argon2 = mlkem_ct = x_ct = None
    if mode == MODE_PASSWORD:
        if len(data) < HEADER_SIZE_PASSWORD + TAG_SIZE:
            raise UnsupportedFormatError("The container is truncated.")
        kind, memory, passes, lanes = _PASSWORD_BLOCK.unpack_from(data, pos)
        pos += _PASSWORD_BLOCK.size
        if kind not in _PASSWORD_KINDS:
            raise UnsupportedFormatError("Unsupported password kind.")
        if not (ARGON2_MEMORY_RANGE[0] <= memory <= ARGON2_MEMORY_RANGE[1]
                and ARGON2_PASSES_RANGE[0] <= passes <= ARGON2_PASSES_RANGE[1]
                and ARGON2_LANES_RANGE[0] <= lanes <= ARGON2_LANES_RANGE[1]
                and memory >= 8 * lanes):
            raise UnsupportedFormatError("Unsupported key-derivation parameters.")
        argon2 = (memory, passes, lanes)
        salt = bytes(data[pos:pos + SALT_SIZE])
        pos += SALT_SIZE
    else:
        if len(data) < HEADER_SIZE_KEYS + TAG_SIZE:
            raise UnsupportedFormatError("The container is truncated.")
        salt = bytes(data[pos:pos + SALT_SIZE])
        pos += SALT_SIZE
        mlkem_ct = bytes(data[pos:pos + MLKEM_CIPHERTEXT_SIZE])
        pos += MLKEM_CIPHERTEXT_SIZE
        x_ct = bytes(data[pos:pos + X25519_SIZE])
        pos += X25519_SIZE
    check = bytes(data[pos:pos + CHECK_SIZE])
    pos += CHECK_SIZE
    nonce = bytes(data[pos:pos + NONCE_SIZE])
    pos += NONCE_SIZE
    body = data[pos:]
    if not TAG_SIZE <= len(body) <= _MAX_PLAINTEXT[content_type] + TAG_SIZE:
        raise UnsupportedFormatError("Invalid FSS3 content size.")
    return _Parsed(mode, suite, content_type, kind, argon2, salt, mlkem_ct, x_ct,
                   check, nonce, bytes(data[:pos]), body)


def inspect(container: bytes) -> ContainerInfo:
    """Read the public header (mode, content type...) without decrypting,
    so the interface knows whether to ask for a password or a key."""
    p = _parse(container)
    return ContainerInfo(p.mode, p.content_type, p.password_kind, len(container))


def detect_generation(data: bytes) -> Optional[str]:
    """'FSS3', 'FSS2', 'FSS1' or None, from the first bytes (raw or Base64),
    or 'FSS3' when the text contains an armored FSS3 block."""
    if isinstance(data, str):
        data = data.encode("utf-8", errors="ignore")
    head = bytes(data[:4]) if isinstance(data, (bytes, bytearray)) else b""
    if head != MAGIC and MESSAGE_BEGIN.encode("ascii") in data:
        return "FSS3"
    for name in ("FSS3", "FSS2", "FSS1"):
        if head == name.encode("ascii"):
            return name
    try:
        sample = b"".join(bytes(data[:64]).split())[:8]
        head = base64.b64decode(sample + b"=" * (-len(sample) % 4))[:4]
    except Exception:
        return None
    for name in ("FSS3", "FSS2", "FSS1"):
        if head == name.encode("ascii"):
            return name
    return None


def _kdf_info(purpose: bytes, prefix: bytes) -> bytes:
    return MAGIC + bytes([len(purpose)]) + purpose + prefix


def _derive(ikm: bytes, salt: bytes, prefix: bytes) -> Tuple[bytes, bytes]:
    """AES key and check value, from independent HKDF-SHA-256 outputs."""
    key = HKDF(hashes.SHA256(), KEY_SIZE, salt, _kdf_info(b"aes-256-gcm key", prefix)).derive(ikm)
    check = HKDF(hashes.SHA256(), CHECK_SIZE, salt, _kdf_info(b"check value", prefix)).derive(ikm)
    return key, check


def _argon2(password_bytes: bytes, salt: bytes, params: Tuple[int, int, int]) -> bytes:
    memory, passes, lanes = params
    return Argon2id(salt=salt, length=KEY_SIZE, iterations=passes, lanes=lanes,
                    memory_cost=memory).derive(password_bytes)


def _combine(ss_mlkem: bytes, ss_x: bytes, ct_mlkem: bytes, ct_x: bytes,
             ek_mlkem: bytes, ek_x: bytes) -> bytes:
    """Universal combiner (draft-irtf-cfrg-hybrid-kems-11, section 5.1.3)
    with KDF = SHA3-256 and Label = 'FSS3-KEM-v1'."""
    return hashlib.sha3_256(ss_mlkem + ss_x + ct_mlkem + ct_x + ek_mlkem + ek_x + KEM_LABEL).digest()


def _seal(header_without_tail: bytes, ikm: bytes, salt: bytes, prefix: bytes,
          plaintext: bytes) -> bytes:
    key, check = _derive(ikm, salt, prefix)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = header_without_tail + check + nonce
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def _require_content_type(content_type: int) -> None:
    if content_type not in _CONTENT_TYPES:
        raise FSS3Error("Unknown content type.")


def encrypt_with_password(plaintext: bytes, content_type: int, password: str,
                          password_kind: int = PASSWORD_FREE) -> bytes:
    """Password mode. password_kind is PASSWORD_PASSPHRASE only for an
    unmodified passphrase from generate_passphrase(); anything else
    (typed passwords, generated characters, edited passphrases) is
    PASSWORD_FREE and is used exactly as given."""
    _require_content_type(content_type)
    if password_kind not in _PASSWORD_KINDS:
        raise FSS3Error("Unknown password kind.")
    check_password_policy(password)
    if password_kind == PASSWORD_PASSPHRASE and not _is_generated_passphrase(password):
        raise PasswordPolicyError("This is not a generated passphrase.")
    plaintext = bytes(plaintext)
    _check_plaintext(content_type, plaintext)
    salt = secrets.token_bytes(SALT_SIZE)
    params = (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES)
    prefix = _fixed_prefix(MODE_PASSWORD, content_type)
    head = prefix + _PASSWORD_BLOCK.pack(password_kind, *params) + salt
    ikm = _argon2(_password_bytes(password, password_kind), salt, params)
    return _seal(head, ikm, salt, prefix, plaintext)


def encrypt_with_public_key(plaintext: bytes, content_type: int, public_key: PublicKey) -> bytes:
    """Keys mode: only the holder of the matching private key can open it."""
    _require_content_type(content_type)
    if content_type == CONTENT_PRIVATE_KEY:
        raise FSS3Error("A private key must be stored in password mode.")
    if not isinstance(public_key, PublicKey):
        raise FSS3Error("An FSS3 public key is required.")
    plaintext = bytes(plaintext)
    _check_plaintext(content_type, plaintext)
    ss_mlkem, ct_mlkem = public_key._mlkem.encapsulate()
    ephemeral = x25519.X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    try:
        ss_x = ephemeral.exchange(public_key._x25519)
    except Exception:
        raise FSS3Error("Invalid FSS3 public key.") from None
    ikm = _combine(ss_mlkem, ss_x, ct_mlkem, ct_x, public_key._mlkem_bytes, public_key._x25519_bytes)
    salt = secrets.token_bytes(SALT_SIZE)
    prefix = _fixed_prefix(MODE_KEYS, content_type)
    head = prefix + salt + ct_mlkem + ct_x
    return _seal(head, ikm, salt, prefix, plaintext)


def decrypt(container: bytes, password: Optional[str] = None,
            private_key: Optional[PrivateKey] = None) -> Tuple[int, bytes]:
    """Open a container. Returns (content_type, plaintext).

    Errors: UnsupportedFormatError (not FSS3 / unsupported / malformed),
    WrongSecretError (the password or key does not open it; detected from
    the check value before touching the content), DamagedDataError (right
    secret, altered or damaged content). Nothing partial is ever returned."""
    p = _parse(container)
    prefix = p.header[:_COMMON.size]
    if p.mode == MODE_PASSWORD:
        if password is None:
            raise FSS3Error("This container needs a password.")
        if len(_nfc(password)) > PASSWORD_MAX_LENGTH:
            raise WrongSecretError("The password does not open this file.")
        ikm = _argon2(_password_bytes(password, p.password_kind), p.salt, p.argon2)
    else:
        if not isinstance(private_key, PrivateKey):
            raise FSS3Error("This container needs a private key.")
        try:
            ss_mlkem = private_key._mlkem.decapsulate(p.mlkem_ct)
            ss_x = private_key._x25519.exchange(x25519.X25519PublicKey.from_public_bytes(p.x25519_ct))
        except Exception:
            raise DamagedDataError("The file is damaged or has been altered.") from None
        pub = private_key.public_key
        ikm = _combine(ss_mlkem, ss_x, p.mlkem_ct, p.x25519_ct, pub._mlkem_bytes, pub._x25519_bytes)
    key, check = _derive(ikm, p.salt, prefix)
    if not hmac.compare_digest(check, p.check):
        if p.mode == MODE_PASSWORD:
            raise WrongSecretError("The password does not open this file.")
        raise WrongSecretError("This key does not open this file.")
    try:
        plaintext = AESGCM(key).decrypt(p.nonce, p.body, p.header)
    except InvalidTag:
        raise DamagedDataError("The file is damaged or has been altered.") from None
    try:
        _check_plaintext(p.content_type, plaintext)
    except FSS3Error:
        raise DamagedDataError("The decrypted content is not valid for its type.") from None
    return p.content_type, plaintext


# ---------------------------------------------------------------------------
# Text form of containers (Base64, for chat, e-mail, QR and audio)
# ---------------------------------------------------------------------------
def container_to_text(container: bytes) -> str:
    """Base64 on a single line."""
    _parse(container)
    return base64.b64encode(container).decode("ascii")


def container_to_armor(container: bytes) -> str:
    """Armored form for e-mail and documents: the Base64 in lines of 76
    characters between MESSAGE_BEGIN and MESSAGE_END."""
    body = container_to_text(container)
    lines = [body[i:i + ARMOR_LINE_LENGTH] for i in range(0, len(body), ARMOR_LINE_LENGTH)]
    return "\n".join([MESSAGE_BEGIN, *lines, MESSAGE_END]) + "\n"


def _armored_body(text: str) -> Optional[str]:
    """Base64 inside the first armored block, or None if there is no block.
    Quoting marks of e-mail replies ('> ') at the start of lines are ignored."""
    start = text.find(MESSAGE_BEGIN)
    if start < 0:
        return None
    end = text.find(MESSAGE_END, start + len(MESSAGE_BEGIN))
    if end < 0:
        raise UnsupportedFormatError("The FSS3 message is incomplete: its END line is missing.")
    lines = text[start + len(MESSAGE_BEGIN):end].splitlines()
    return "".join(re.sub(r"^[\s>]*", "", line).strip() for line in lines)


def container_from_text(text) -> bytes:
    """Accepts raw container bytes, one-line Base64 (spaces and line breaks
    ignored) or an armored block, also inside a longer text."""
    if isinstance(text, (bytes, bytearray)):
        if bytes(text[:4]) == MAGIC:
            _parse(bytes(text))
            return bytes(text)
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise UnsupportedFormatError("This text is not an FSS3 container.") from None
    if not isinstance(text, str) or len(text) > MAX_CONTAINER_TEXT_SIZE:
        raise UnsupportedFormatError("Invalid FSS3 text.")
    body = _armored_body(text)
    if body is None:
        body = "".join(text.split())
    try:
        data = base64.b64decode(body, validate=True)
    except Exception:
        raise UnsupportedFormatError("This text is not an FSS3 container.") from None
    _parse(data)
    return data


# ---------------------------------------------------------------------------
# Authentication to sites and programs (FSS3-AUTH, from core 2.3.0)
#
# Challenge and response based on key encapsulation, without signatures:
# the server encapsulates a fresh secret to the public key of the account,
# and only the matching private key can compute the 32-byte answer. These
# records have their own magic ("FSSA"), their own key type and their own
# combiner label, so a login challenge can never be exchanged with an FSS3
# container, nor a login key with a message key.
#
# One key: the sign-in key is derived from the FSS3 private key of the user
# and is different for every site or program and account. It is used in memory and
# never written to a file. It does not reveal the FSS3 key and cannot open
# messages or files.
#   96 bytes = HKDF-SHA-256(ML-KEM seed (64) | X25519 secret (32), no salt,
#              "FSS3-AUTH login key v1" | realm length (2) | realm |
#              account length (2) | account)
#   The first 64 bytes are the ML-KEM-1024 seed, the last 32 the X25519
#   secret. The realm is the origin of the site. For a program that can be
#   opened from more than one address, it is a random code that the program
#   creates once: a short name, "-" and 32 hex digits.
#
# Layout (big-endian). Every record starts with:
#   magic "FSSA" (4) | version 0x01 (1) | record type (1) | suite (1)
# Record type 1 is reserved (key file of the first prototypes).
# Challenge (type 2): purpose (1) | expiry, Unix seconds (8) | id (16) |
#   session binding (32) | ML-KEM-1024 ciphertext (1568) | X25519
#   ephemeral key (32) | origin length (2) | origin | confirmation (32)
# Response (type 3): challenge id (16) | answer (32)
#
# Duties of the server, which this stateless engine cannot do alone: keep
# the PendingAuth of each challenge, remove it at the FIRST answer (right
# or wrong) before verifying, limit the attempts, and use HTTPS.
# ---------------------------------------------------------------------------
AUTH_MAGIC = b"FSSA"
AUTH_VERSION = 1
AUTH_KEM_LABEL = b"FSS3-AUTH-v1"
AUTH_LOGIN_LABEL = b"FSS3-AUTH login key v1"

AUTH_LOGIN = 0x01      # sign in with a registered key
AUTH_REGISTER = 0x02   # prove possession of a key being registered
_AUTH_PURPOSES = (AUTH_LOGIN, AUTH_REGISTER)

_AUTH_CHALLENGE = 0x02
_AUTH_RESPONSE = 0x03

AUTH_KEY_VERSION = 0x11                 # never valid as an FSS3 message key
AUTH_PUBLIC_KEY_SIZE = PUBLIC_KEY_SIZE  # 1601
AUTH_LIFETIME = 60                      # seconds
AUTH_LIFETIME_RANGE = (10, 300)
AUTH_ID_SIZE = 16
AUTH_MAC_SIZE = 32
AUTH_MAX_NAME_BYTES = 255
AUTH_MIN_SESSION_ID = 16
AUTH_PUBLIC_KEY_BEGIN = "-----BEGIN FSS3 AUTH PUBLIC KEY-----"
AUTH_PUBLIC_KEY_END = "-----END FSS3 AUTH PUBLIC KEY-----"

_AUTH_COMMON = struct.Struct(">4sBBB")          # magic, version, record type, suite
_AUTH_HEAD = struct.Struct(">BQ16s32s")         # purpose, expiry, id, session binding
_U16 = struct.Struct(">H")
_AUTH_RESPONSE_SIZE = _AUTH_COMMON.size + AUTH_ID_SIZE + AUTH_MAC_SIZE
_AUTH_CHALLENGE_FIXED = (_AUTH_COMMON.size + _AUTH_HEAD.size + MLKEM_CIPHERTEXT_SIZE
                         + X25519_SIZE + _U16.size)

_ORIGIN_RE = re.compile(
    r"(https?)://((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::([1-9][0-9]{0,4}))?")

# Never a possible origin, so the code of a program cannot stand for a site.
_PROGRAM_REALM_RE = re.compile(r"[a-z][a-z0-9]{0,31}-[0-9a-f]{32}")


class AuthError(FSS3Error):
    """The authentication cannot continue. The server must show the user
    one generic message, whatever the reason."""


def _check_origin(origin: str) -> str:
    """Exact browser origin, such as 'https://example.com'. http is allowed
    only for localhost. International names must be in punycode form."""
    match = _ORIGIN_RE.fullmatch(origin) if isinstance(origin, str) and len(origin) <= AUTH_MAX_NAME_BYTES else None
    if not match:
        raise AuthError("Invalid site origin.")
    scheme, host, port = match.groups()
    if scheme == "http" and host not in ("localhost", "127.0.0.1"):
        raise AuthError("The site must use https.")
    if port and (int(port) > 65535 or port == ("443" if scheme == "https" else "80")):
        raise AuthError("Invalid site origin.")
    return origin


def _check_account(account: str) -> str:
    """Account name, compared exactly after Unicode NFC."""
    if not isinstance(account, str):
        raise AuthError("Invalid account name.")
    account = _nfc(account)
    try:
        size = len(account.encode("utf-8"))
    except UnicodeEncodeError:
        raise AuthError("Invalid account name.") from None
    if not 1 <= size <= AUTH_MAX_NAME_BYTES or any(unicodedata.category(ch) == "Cc" for ch in account):
        raise AuthError("Invalid account name.")
    return account


def _sized(text: str) -> bytes:
    data = text.encode("utf-8")
    return _U16.pack(len(data)) + data


def _read_sized(data: bytes, pos: int) -> Tuple[str, int]:
    if pos + _U16.size > len(data):
        raise DamagedDataError("The authentication data is not valid.")
    (size,) = _U16.unpack_from(data, pos)
    pos += _U16.size
    if size > AUTH_MAX_NAME_BYTES or pos + size > len(data):
        raise DamagedDataError("The authentication data is not valid.")
    try:
        return data[pos:pos + size].decode("utf-8"), pos + size
    except UnicodeDecodeError:
        raise DamagedDataError("The authentication data is not valid.") from None


def _auth_prefix(record: int, suite: int) -> bytes:
    return _AUTH_COMMON.pack(AUTH_MAGIC, AUTH_VERSION, record, suite)


def _auth_record(data, record: int, suite: int, minimum: int, maximum: int) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or not minimum <= len(data) <= maximum:
        raise UnsupportedFormatError("This is not a valid FSS3 authentication record.")
    data = bytes(data)
    if data[:_AUTH_COMMON.size] != _auth_prefix(record, suite):
        raise UnsupportedFormatError("Unsupported FSS3 authentication record.")
    return data


class AuthPublicKey:
    """Public key for signing in to one site. The server stores it."""

    __slots__ = ("_key",)

    def __init__(self, mlkem_bytes: bytes, x25519_bytes: bytes):
        self._key = PublicKey(mlkem_bytes, x25519_bytes)

    @classmethod
    def from_bytes(cls, data: bytes) -> "AuthPublicKey":
        if (not isinstance(data, (bytes, bytearray)) or len(data) != AUTH_PUBLIC_KEY_SIZE
                or data[0] != AUTH_KEY_VERSION):
            raise UnsupportedFormatError("Invalid FSS3 authentication public key.")
        return cls(data[1:1 + MLKEM_PUBLIC_SIZE], data[1 + MLKEM_PUBLIC_SIZE:])

    @classmethod
    def from_text(cls, text: str) -> "AuthPublicKey":
        if not isinstance(text, str) or len(text) > 8192:
            raise UnsupportedFormatError("Invalid FSS3 authentication public key.")
        match = re.search(re.escape(AUTH_PUBLIC_KEY_BEGIN) + r"(.*?)" + re.escape(AUTH_PUBLIC_KEY_END),
                          text, re.S)
        if not match:
            raise UnsupportedFormatError("This is not an FSS3 authentication public key.")
        try:
            data = base64.b64decode("".join(match.group(1).split()), validate=True)
        except Exception:
            raise UnsupportedFormatError("Invalid FSS3 authentication public key.") from None
        return cls.from_bytes(data)

    def to_bytes(self) -> bytes:
        return bytes([AUTH_KEY_VERSION]) + self._key._mlkem_bytes + self._key._x25519_bytes

    def to_text(self) -> str:
        body = base64.b64encode(self.to_bytes()).decode("ascii")
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return "\n".join([AUTH_PUBLIC_KEY_BEGIN, *lines, AUTH_PUBLIC_KEY_END]) + "\n"

    def fingerprint(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    def __eq__(self, other):
        return isinstance(other, AuthPublicKey) and hmac.compare_digest(self.to_bytes(), other.to_bytes())

    def __hash__(self):
        return hash(self.to_bytes())

    def __repr__(self):
        return f"<FSS3 AuthPublicKey {self.fingerprint()[:16]}>"


class AuthPrivateKey:
    """Private key for one account on one site or program, made by
    derive_auth_key() and held in memory only. It can answer challenges and
    nothing else."""

    __slots__ = ("_mlkem", "_x25519", "_public", "_origin", "_account")

    def __init__(self, seeds: bytes, origin: str, account: str):
        self._origin = _check_origin(origin)
        self._account = _check_account(account)
        self._mlkem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seeds[:MLKEM_SEED_SIZE])
        self._x25519 = x25519.X25519PrivateKey.from_private_bytes(seeds[MLKEM_SEED_SIZE:])
        self._public = AuthPublicKey(self._mlkem.public_key().public_bytes_raw(),
                                     self._x25519.public_key().public_bytes_raw())

    @property
    def public_key(self) -> AuthPublicKey:
        return self._public

    @property
    def origin(self) -> str:
        return self._origin

    @property
    def account(self) -> str:
        return self._account

    def __repr__(self):
        return f"<FSS3 AuthPrivateKey for {self._public.fingerprint()[:16]}>"


def derive_auth_key(private_key: PrivateKey, browser_origin: str, account: str,
                    program_realm: Optional[str] = None) -> AuthPrivateKey:
    """CLIENT. Sign-in key of one account on one site or program, derived
    from the FSS3 private key opened with load_private_key(). The same
    inputs always give the same key, so there is nothing to save.
    browser_origin must come from the browser itself, never from the page.
    program_realm is the code of a program: the key then depends on that
    code and not on the address, while challenges stay bound to the
    address."""
    if not isinstance(private_key, PrivateKey):
        raise AuthError("An FSS3 private key is required.")
    origin, account = _check_origin(browser_origin), _check_account(account)
    if program_realm is None:
        realm = origin
    elif isinstance(program_realm, str) and _PROGRAM_REALM_RE.fullmatch(program_realm):
        realm = program_realm
    else:
        raise AuthError("Invalid program code.")
    seeds = HKDF(hashes.SHA256(), MLKEM_SEED_SIZE + X25519_SIZE, None,
                 AUTH_LOGIN_LABEL + _sized(realm) + _sized(account)).derive(
        private_key._mlkem.private_bytes_raw() + private_key._x25519.private_bytes_raw())
    return AuthPrivateKey(seeds, origin, account)


def generate_decoy_auth_key() -> AuthPublicKey:
    """Public key without an owner. The server creates one at start-up and
    uses it for unknown accounts, so that the challenge does not reveal
    whether an account exists."""
    return AuthPublicKey(
        mlkem.MLKEM1024PrivateKey.from_seed_bytes(secrets.token_bytes(MLKEM_SEED_SIZE))
        .public_key().public_bytes_raw(),
        x25519.X25519PrivateKey.generate().public_key().public_bytes_raw())


def _auth_keys(ss_mlkem: bytes, ss_x: bytes, ct_mlkem: bytes, ct_x: bytes, public: AuthPublicKey,
               challenge_id: bytes, purpose: int, origin: str, account: str) -> Tuple[bytes, bytes]:
    """Confirmation key and answer key. Same universal combiner as
    _combine(), with the authentication label."""
    ikm = hashlib.sha3_256(ss_mlkem + ss_x + ct_mlkem + ct_x + public._key._mlkem_bytes
                           + public._key._x25519_bytes + AUTH_KEM_LABEL).digest()
    context = (_auth_prefix(_AUTH_CHALLENGE, SUITE_KEYS_V1) + bytes([purpose])
               + _sized(origin) + _sized(account))

    def key(use: bytes) -> bytes:
        info = AUTH_MAGIC + bytes([len(use)]) + use + context
        return HKDF(hashes.SHA256(), KEY_SIZE, challenge_id, info).derive(ikm)
    return key(b"confirmation"), key(b"answer")


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _session_binding(session_id: bytes) -> bytes:
    if not isinstance(session_id, (bytes, bytearray)) or len(session_id) < AUTH_MIN_SESSION_ID:
        raise AuthError("The session identifier must be random, at least 16 bytes.")
    return hashlib.sha256(b"FSS3-AUTH-v1 session" + bytes(session_id)).digest()


@dataclass(frozen=True)
class PendingAuth:
    """What the server keeps for one challenge. It does not contain the
    answer, only its SHA-256: reading it does not allow signing in."""
    challenge_id: bytes
    purpose: int
    origin: str
    account: str
    expires: int
    session_binding: bytes
    answer_hash: bytes


def create_auth_challenge(public_key: AuthPublicKey, origin: str, account: str, session_id: bytes,
                          purpose: int = AUTH_LOGIN, lifetime: int = AUTH_LIFETIME,
                          now: Optional[float] = None) -> Tuple[bytes, PendingAuth]:
    """SERVER. Returns the challenge to send and the state to keep.
    session_id is the random identifier of the browser session that asked
    to sign in; 'now' is for tests only."""
    if not isinstance(public_key, AuthPublicKey):
        raise AuthError("An FSS3 authentication public key is required.")
    if purpose not in _AUTH_PURPOSES:
        raise AuthError("Unknown authentication purpose.")
    if not AUTH_LIFETIME_RANGE[0] <= lifetime <= AUTH_LIFETIME_RANGE[1]:
        raise AuthError("Invalid challenge lifetime.")
    origin, account = _check_origin(origin), _check_account(account)
    binding = _session_binding(session_id)
    expires = int(time.time() if now is None else now) + int(lifetime)
    challenge_id = secrets.token_bytes(AUTH_ID_SIZE)
    ss_mlkem, ct_mlkem = public_key._key._mlkem.encapsulate()
    ephemeral = x25519.X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    try:
        ss_x = ephemeral.exchange(public_key._key._x25519)
    except Exception:
        raise UnsupportedFormatError("Invalid FSS3 authentication public key.") from None
    confirm_key, answer_key = _auth_keys(ss_mlkem, ss_x, ct_mlkem, ct_x, public_key,
                                         challenge_id, purpose, origin, account)
    head = (_auth_prefix(_AUTH_CHALLENGE, SUITE_KEYS_V1)
            + _AUTH_HEAD.pack(purpose, expires, challenge_id, binding)
            + ct_mlkem + ct_x + _sized(origin))
    challenge = head + _mac(confirm_key, head)
    answer_hash = hashlib.sha256(_mac(answer_key, challenge)).digest()
    return challenge, PendingAuth(challenge_id, purpose, origin, account, expires, binding, answer_hash)


def answer_auth_challenge(challenge: bytes, private_key: AuthPrivateKey, browser_origin: str,
                          purpose: int = AUTH_LOGIN) -> bytes:
    """CLIENT. browser_origin must come from the browser itself, never from
    the page or from the challenge. The shared secret never leaves this
    function. The expiry is checked by the server, with its own clock."""
    if not isinstance(private_key, AuthPrivateKey):
        raise AuthError("An FSS3 authentication key is required.")
    if browser_origin != private_key.origin:
        raise AuthError("This key belongs to a different site.")
    data = _auth_record(challenge, _AUTH_CHALLENGE, SUITE_KEYS_V1,
                        _AUTH_CHALLENGE_FIXED + 1 + AUTH_MAC_SIZE,
                        _AUTH_CHALLENGE_FIXED + AUTH_MAX_NAME_BYTES + AUTH_MAC_SIZE)
    pos = _AUTH_COMMON.size
    found_purpose, _, challenge_id, _ = _AUTH_HEAD.unpack_from(data, pos)
    pos += _AUTH_HEAD.size
    ct_mlkem = data[pos:pos + MLKEM_CIPHERTEXT_SIZE]
    pos += MLKEM_CIPHERTEXT_SIZE
    ct_x = data[pos:pos + X25519_SIZE]
    pos += X25519_SIZE
    origin, pos = _read_sized(data, pos)
    if pos + AUTH_MAC_SIZE != len(data):
        raise DamagedDataError("The authentication data is not valid.")
    if origin != private_key.origin:
        raise AuthError("This challenge comes from a different site.")
    if purpose not in _AUTH_PURPOSES or found_purpose != purpose:
        raise AuthError("This challenge is for a different operation.")
    try:
        ss_mlkem = private_key._mlkem.decapsulate(ct_mlkem)
        ss_x = private_key._x25519.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    except Exception:
        raise AuthError("This challenge is not for this key.") from None
    confirm_key, answer_key = _auth_keys(ss_mlkem, ss_x, ct_mlkem, ct_x, private_key.public_key,
                                         challenge_id, purpose, origin, private_key.account)
    if not hmac.compare_digest(_mac(confirm_key, data[:pos]), data[pos:]):
        raise AuthError("This challenge is not for this key.")
    return _auth_prefix(_AUTH_RESPONSE, SUITE_KEYS_V1) + challenge_id + _mac(answer_key, data)


def auth_response_id(response: bytes) -> bytes:
    """SERVER. Identifier of the challenge being answered, to find (and
    remove) its PendingAuth before calling verify_auth_response()."""
    data = _auth_record(response, _AUTH_RESPONSE, SUITE_KEYS_V1, _AUTH_RESPONSE_SIZE, _AUTH_RESPONSE_SIZE)
    return data[_AUTH_COMMON.size:_AUTH_COMMON.size + AUTH_ID_SIZE]


def verify_auth_response(response: bytes, pending: PendingAuth, session_id: bytes,
                         purpose: int = AUTH_LOGIN, now: Optional[float] = None) -> bool:
    """SERVER. True only for the right answer, in time, from the same browser
    session and for the same operation. The caller must already have removed
    'pending' from its store, so that no challenge can be used twice."""
    try:
        challenge_id = auth_response_id(response)
        binding = _session_binding(session_id)
    except FSS3Error:
        return False
    answer = bytes(response)[-AUTH_MAC_SIZE:]
    valid = hmac.compare_digest(hashlib.sha256(answer).digest(), pending.answer_hash)
    valid &= hmac.compare_digest(challenge_id, pending.challenge_id)
    valid &= hmac.compare_digest(binding, pending.session_binding)
    valid &= purpose == pending.purpose
    valid &= (time.time() if now is None else now) < pending.expires
    return bool(valid)
