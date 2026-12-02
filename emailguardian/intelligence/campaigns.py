"""Offline TF-IDF similarity clustering. Similarity does not prove common attacker attribution."""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

def cluster_messages(records: list[dict],threshold: float=.78)->dict:
    if not 0<threshold<=1:raise ValueError("threshold must be between 0 and 1")
    if not records:return {"clusters":[],"unclustered":[]}
    if len(records)>500:raise ValueError("At most 500 messages can be clustered in one request.")
    texts=[(str(r.get("subject",""))+" "+str(r.get("body",""))).strip() for r in records]
    if len(texts)<2:return {"clusters":[],"unclustered":[r.get("scan_id",i) for i,r in enumerate(records)]}
    matrix=TfidfVectorizer(ngram_range=(1,2),min_df=1,max_features=30000).fit_transform(texts)
    similarities=cosine_similarity(matrix);parent=list(range(len(records)))
    def find(x):
        while parent[x]!=x:parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(a,b):
        ra,rb=find(a),find(b)
        if ra!=rb:parent[rb]=ra
    for i in range(len(records)):
        for j in range(i+1,len(records)):
            if similarities[i,j]>=threshold:union(i,j)
    groups={}
    for i in range(len(records)):groups.setdefault(find(i),[]).append(i)
    clusters=[];clustered=set()
    for indexes in groups.values():
        if len(indexes)<2:continue
        clustered.update(indexes);pairs=[float(similarities[i,j]) for pos,i in enumerate(indexes) for j in indexes[pos+1:]]
        clusters.append({"members":[records[i].get("scan_id",i) for i in indexes],"minimum_pair_similarity":min(pairs) if pairs else 1.0,"similarity_threshold":threshold})
    return {"clusters":clusters,"unclustered":[records[i].get("scan_id",i) for i in range(len(records)) if i not in clustered],"note":"Connected components of text-similarity edges; similarity does not establish common attacker attribution."}
