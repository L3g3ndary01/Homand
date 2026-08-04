"""Reverse-engineer probable names from an email local-part.

'alnaama1mohammed@gmail.com' -> ['Alnaama Mohammed', 'Mohammed Alnaama']
'mohammed.alnaama@gmail.com'  -> ['Mohammed Alnaama', 'Alnaama Mohammed']
'mohammedalnaama@gmail.com'   -> split via common-name dictionary.
"""
import re

_GIVEN = set("""
mohammed mohamed muhammad ahmed ahmad ali omar umar hasan hassan hussein hussain husain
abdullah abdallah abdul ibrahim youssef yousef yusuf ismail ishmael khaled khalid saad
said sayed said fatima khadija aisha zaynab maria sara fatma huda noura nora ayesha
hamad hamdan hamed halim hamza hussam khalifa abdulla abdulrahman abdulaziz abdulmohsen
fahad fahd saud sultan bandar turki nawaf nasser naser salem salim majed majid fadi fady
rafik tarek tamer samy sami samir karim kareem ramy rami hany hani sherif sharif mona
laila layla rania rasha dina amr ayman amir ammar adnan adel adil osman othman ziad
zedan walid waleed waheed yacoub yaqub mazen marwan makram mansour mahmoud mostafa
mustafa moustafa hazem hossam hisham hesham eslam islam emad emad badr bilal belal
nabil nabeel kamil kamel jamil jameel jehad jihad jameel ghassan ghazi fawzi fawaz
faheem fayez faisal faisel fathi fateh essam essam ehssan elias elie adham akram arif
ashraf asim asad asaad ayad aziz azzam barakat bashar bashir basel basem
james john robert michael william david richard joseph thomas charles christopher daniel
matthew anthony mark donald steven paul andrew joshua kenneth kevin brian george edward
ronald timothy jason jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin
scott brandon benjamin samuel gregory alex patrick jack dennis jerry tyler aaron jose
adam nathan carlos louis sean henry austin alexander dylan mike bob dan sam frank
sarah jessica emily amanda amy emma lisa michelle laura ashley jennifer sophia olivia
isabella ava mia charlotte
""".split())

_SURNAMES = set("""
alnaama naama naami naim naimi alabood almarri almohannadi alkhater alkhalifa alkuwari
alhitmi almannai alansari althani albaker alhaddad alhashmi aljasim aljassim alkhaled
almutawa alnaimi alnuaimi alobaidli alotaibi alrashed alsayed alsuwaidi alshaikh
alshamsi alshammari altamimi albaker alqassim alghaferi alkuwari alkuwari alkubaisi
almesaif almulla alshanfari alhajri alkhor alkuwari aljaber alzaman alzubaidy
abdullah abbas abadi abu abdel abdul abbas abidi abou achour ade agil akhtar alam ali
allan allen anderson andrews armstrong arnold baker barnes bell bennett benson berry
bishop black blake boyd bradley brooks brown bryant burke burns butler campbell carlson
carpenter carter castro chapman chavez clark coleman collins cook cooper cox crawford
cruz cunningham curry davis dean delgado diaz dixon doe douglas duncan edwards ellis
evans ferguson fernandez fischer flores ford foster fowler fox franklin freeman fulton
garcia gardner garrett gibson gilbert gill glover gomez gonzalez gordon gould graham
grant gray green griffin gutierrez hale hall hamilton hansen harper harris hart harvey
hawkins hayes henderson henry hernandez hill hoffman holland holmes holt hopkins howard
hubbard hudson hughes hunt jackson jacobs james jarvis jenkins jennings jensen jones
jordan joseph kane kennedy kim king knight kramer lambert lane larsen lawrence lee lewis
li lindsey liu long lopez love lowe lucas lynch manning marino marshall martin martinez
mason matthews mayer mccarthy mcdaniel mcdonald mcgee mckinney mclaughlin medina mendez
meyer miller mills mitchell montgomery moore moreno morgan morris morrison morse moss
murphy murray myers nelson newman newton nguyen nichols nolan norris nunez obrien olson
owen parker parrish patel patterson paul payne pearson perry peterson petty phillips
pierce porter potter powell price ramirez ramos rasmussen reed reese reid reynolds
rhodes ricci richards richardson riley robinson rodgers rodriguez rogers rojas ross
rowe ruiz russell ryan salas sanchez sanders sandoval santos schmidt schneider schwartz
scott sharpe shaw simmons simpson sims singleton sloan smith snead snyder spencer
stanley steele stephens stewart stone sullivan summers sutton swanson taylor thomas
thompson todd torres townsend tran travis tucker turner vaughan vazquez wade wagner
walker wallace walsh walton ward warren washington watson weaver webb weber webster
welch wells west wheeler white whitney wilcox williams willis wilson wise wong woods
wright young zimmerman
""".split())


def _split_concatenated(token):
    low = token.lower()
    n = len(low)
    for i in range(min(n - 1, 18), 1, -1):
        pre, suf = low[:i], low[i:]
        if not suf or len(suf) < 2:
            continue
        if pre in _GIVEN and (suf in _SURNAMES or suf in _GIVEN):
            return [pre, suf]
    for i in range(min(n - 1, 18), 1, -1):
        pre, suf = low[:i], low[i:]
        if not suf or len(suf) < 2:
            continue
        if pre in _SURNAMES and suf in _GIVEN:
            return [pre, suf]
    return None


def name_tokens(local):
    s = re.sub(r"[0-9]+", " ", local)
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s)
    s = re.sub(r"[_\-.]+", " ", s)
    toks = [t for t in re.findall(r"[A-Za-z]{2,}", s) if len(t) >= 2]
    if not toks:
        return []
    if len(toks) == 1 and len(toks[0]) >= 9:
        split = _split_concatenated(toks[0])
        if split:
            toks = split
    return toks


def name_candidates(local):
    """Return title-cased full-name guesses, most likely first."""
    toks = name_tokens(local)
    if not toks:
        return []
    names = set()
    names.add(" ".join(toks))
    if len(toks) >= 2:
        names.add(" ".join(reversed(toks)))
    if len(toks) >= 3:
        names.add(" ".join(toks[:2]))
        names.add(toks[0] + " " + toks[2])
    ordered = [n.title() for n in sorted(names)]
    ordered.sort(key=len)
    return ordered
