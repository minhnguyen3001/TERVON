# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def import(params)
    YAML.safe_load(params[:file].read)
  end
end
